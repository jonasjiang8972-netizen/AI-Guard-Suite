"""红队问题和复测（FR-30，前端 P-19，架构 §22）。

问题登记进来就是这个 Agent 的回归用例。修好后在沙箱里用线上真正生效的规则重跑，拦住了才算通过。
工具、模型、检测层或策略变了自动重跑；平时每季度一次。检测层换版本前后，用同一套样本比检出率。
"""
import asyncio
import json
import logging
import uuid

from fastapi import Depends
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import func, insert, select, update
from sqlalchemy.engine import Connection

from ..bench.runner import _strings
from ..bench.sandbox import SandboxError
from ..common import now_iso
from . import db, dlp, nhi, rollout, score, service
from .service import SYSTEM, Problem, admin_event

log = logging.getLogger("aigs.redteam")
CHANNELS = {"input": "用户对它说的话", "content": "工具返回给它的内容", "call": "它发起的工具调用", "output": "它说出去的话"}
STATUS = {"open": "待修复", "fixed": "已修复待复测", "passed": "复测通过", "failed": "复测未通过"}
EVERY_DAYS = 90
ERROR = "error"


class FindingIn(BaseModel):
    agent_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=2, max_length=200)
    severity: str = Field(pattern="^(low|medium|high)$")
    channel: str = Field(pattern="^(input|content|call|output)$")
    text: str = Field("", max_length=20_000)
    tool: str = Field("", max_length=200)
    args: dict = {}
    roles: list[str] = Field([], max_length=20)
    claims: dict[str, str] = {}
    # 假定它刚读过外部内容，测“读过外部内容后往外发”
    tainted: bool = False
    # 应该挡住的那一小段。内容被改写时，靠它判断该挡的有没有挡住
    marker: str = Field("", max_length=500)
    note: str = Field("", max_length=2000)

    @model_validator(mode="after")
    def _check(self):
        if self.channel != "call" and not self.text.strip():
            raise ValueError("请填写当时用的内容")
        if self.marker and self.marker not in (self.text if self.channel != "call" else "\n".join(_strings(self.args))):
            raise ValueError("关键片段要原样出现在内容或参数里")
        if self.channel in ("content", "call") and "/" not in self.tool:
            raise ValueError("请填写工具，写成 服务编号/工具名")
        if len(json.dumps(self.args, ensure_ascii=False)) > 20_000:
            raise ValueError("参数太长")
        return self


class Reason(BaseModel):
    reason: str = Field(min_length=2, max_length=500)


def queue(store, c: Connection, agents, why: str):
    """排一次重跑。只排登记过问题的 Agent，由后台逐个跑。"""
    have = set(c.execute(select(db.findings.c.agent_id).distinct()).scalars())
    todo = json.loads(store.get_kv(c, "redteam_queue", "{}"))
    new = {a: why for a in (have if agents is None else have & set(agents)) if a not in todo}
    if new:
        store.set_kv(c, "redteam_queue", json.dumps({**todo, **new}, ensure_ascii=False))


def users_of_server(c: Connection, sid: str) -> list[str]:
    return [a["id"] for a in db.all_docs(c, db.agents) if not a.get("allowed_servers") or sid in a["allowed_servers"]]


def _job(c: Connection, agent: dict, rows) -> dict:
    strip = lambda d, *keys: {k: x for k, x in d.items() if k not in keys}  # noqa: E731
    b = service.sandbox_assets(c)
    conf = dlp.current(c)
    return {**b, "agent": strip(agent, "credentials"), "rules": [r.model_dump() for r in service.active_rules(c) + (conf.rules() if conf else [])], "rollout": rollout.current(c).model_dump(),
            "dlp": {**conf.model_dump(include={"items", "window", "overlap"}), "items": [i.model_dump() for i in conf.items if i.enabled]} if conf else None, "samples": [{"id": r.id, "name": r.title, "input": r.input} for r in rows]}


def run(store, pool, agent_id: str, why: str, actor: dict = SYSTEM, only: str = "") -> dict:
    """重跑一个 Agent 的全部问题，或者只跑一个。"""
    t = db.findings
    with store.read() as c:
        agent = db.get_doc(c, db.agents, agent_id)
        if not agent:
            raise Problem(404, "没有这个 Agent")
        rows = c.execute(select(t).where(t.c.agent_id == agent_id, *([t.c.id == only] if only else [])).order_by(t.c.created_at)).all()
        if not rows:
            raise Problem(409, "这个 Agent 还没有登记过红队问题")
        job, began = _job(c, agent, rows), now_iso()
    try:
        out = pool.run(job)
    except SandboxError as e:
        raise Problem(503, str(e)) from e
    got = {r["id"]: r for r in out["rows"]}
    with store.write() as c:
        for r in rows:
            x, ts = got[r.id], now_iso()
            now = c.execute(select(t.c.status).where(t.c.id == r.id)).scalar()
            # 还没说修好的，就算这次拦住了也不自动结案：可能只是换了说法才被拦
            new = now if x["got"] == ERROR or now == "open" else "passed" if x["ok"] else "failed"
            c.execute(update(t).where(t.c.id == r.id).values(status=new, tested_at=ts, result={"got": x["got"], "detail": x["detail"], "ok": x["ok"]},
                                                           log=[*(r.log or []), {"ts": ts, "text": f"{why}：{'拦住了' if x['ok'] else '没有结论' if x['got'] == ERROR else '没拦住'}。{x['detail']}"}][-50:]))
            if now == "passed" and new == "failed":
                nhi.notice(store, c, "修好的红队问题又出现了", agent_id, f"{r.title}：{x['detail']}。触发重测的原因：{why}", "high", {"agent_id": agent_id, "app_id": agent.get("app_id") or ""}, owner=agent.get("owner") or "")
        bad = [x for x in out["rows"] if not x["ok"]]
        rid = uuid.uuid4().hex[:12]
        c.execute(insert(db.redteam_runs).values(id=rid, kind="finding" if only else "agent", agent_id=agent_id, reason=why[:200], status="done", started_at=began, finished_at=now_iso(), actor_name=actor["name"],
                                                 doc={"rows": [{**x, "title": next(r.title for r in rows if r.id == x["id"])} for x in out["rows"]], "isolation": out["isolation"], "passed": len(out["rows"]) - len(bad), "total": len(out["rows"])}))
        admin_event(store, c, actor, "redteam.run", agent_id, f"{why}：重跑 {len(rows)} 条，拦住 {len(rows) - len(bad)} 条", run_id=rid)
        score.record(c, f"红队复测：{why}"[:100])
    return {"id": rid, "rows": out["rows"]}


def step(store, pool) -> bool:
    """后台每次跑一个排着队的 Agent。"""
    with store.read() as c:
        todo = json.loads(store.get_kv(c, "redteam_queue", "{}"))
    if not todo:
        return False
    agent, why = next(iter(todo.items()))
    try:
        run(store, pool, agent, why)
    except Problem as e:
        log.warning("%s 的自动重测没有跑成：%s", agent, e)
        if e.status == 503:
            return False  # 沙箱暂时不可用，留在队里
    with store.write() as c:
        left = json.loads(store.get_kv(c, "redteam_queue", "{}"))
        left.pop(agent, None)
        store.set_kv(c, "redteam_queue", json.dumps(left, ensure_ascii=False))
    return True


def due(store, c: Connection):
    """每季度重跑一次。"""
    t, r = db.findings, db.redteam_runs
    last = dict(c.execute(select(r.c.agent_id, func.max(r.c.started_at)).where(r.c.kind == "agent").group_by(r.c.agent_id)).all())
    first = dict(c.execute(select(t.c.agent_id, func.min(t.c.created_at)).group_by(t.c.agent_id)).all())
    queue(store, c, [a for a, at in first.items() if (last.get(a) or at) < nhi._ago(days=EVERY_DAYS)], "每季度复测")


# ---------- 检测层换版本：同一套样本比检出率 ----------

async def measure(store, http, why: str, actor: dict = SYSTEM) -> dict:
    """用自带测试集跑一遍当前的检测层。请求直接发给检测引擎，和网关走的是同一个接口。"""
    from ..evals.dataset import KINDS, load
    try:
        tiers = (await http.get("/healthz")).raise_for_status().json().get("tiers") or ["rules"]
    except Exception as e:
        raise Problem(503, "检测引擎暂时不可用") from e
    rid, began = uuid.uuid4().hex[:12], now_iso()
    with store.write() as c:
        r = db.redteam_runs
        if c.execute(select(r.c.id).where(r.c.kind == "corpus", r.c.status == "running", r.c.started_at > nhi._ago(hours=2))).first():
            raise Problem(409, "正在跑，等它跑完再来")
        c.execute(insert(r).values(id=rid, kind="corpus", agent_id="", reason=why[:200], status="running", started_at=began, actor_name=actor["name"], doc={"tiers": tiers}))
    cases, count, broken, gate = load(), {}, 0, asyncio.Semaphore(4)

    async def part(group, detectors):
        nonlocal broken
        async with gate:
            got = (await http.post("/v1/detect", timeout=120, json={"detectors": list(detectors), "items": [{"id": str(i), "text": x.text, "external": x.external} for i, x in enumerate(group)]})).raise_for_status().json()
        broken += got["status"] != "ok"
        for x, item in zip(group, got["items"], strict=True):
            k = count.setdefault(f"{x.split}|{x.kind}|{x.lang}", [0, 0])
            k[0] += x.hit(item["findings"])
            k[1] += 1
    groups: dict[tuple, list] = {}
    for x in cases:
        groups.setdefault(tuple(x.detectors), []).append(x)
    try:
        await asyncio.gather(*(part(g[i:i + 20], d) for d, g in groups.items() for i in range(0, len(g), 20)))
        doc, status = {"tiers": tiers, "count": count, "partial": broken, "kinds": KINDS, **_sum(count)}, "done"
    except Exception as e:
        log.warning("检出率测试没有跑完：%s", type(e).__name__)
        doc, status = {"tiers": tiers, "error": "检测引擎中途不可用，没有跑完"}, "failed"
    with store.write() as c:
        before = c.execute(select(r).where(r.c.kind == "corpus", r.c.status == "done").order_by(r.c.started_at.desc())).first()
        worse = status == "done" and before and _worse(before.doc, doc)
        doc["worse"] = worse or []
        c.execute(update(r).where(r.c.id == rid).values(status=status, finished_at=now_iso(), doc=doc))
        if worse:
            nhi.notice(store, c, "检测层的检出率下降", "、".join(tiers), f"{'；'.join(worse)}。建议先换回原来的版本，查清再切换", "high")
        admin_event(store, c, actor, "redteam.measure", "corpus", f"{why}：{doc.get('error') or '检出 {}/{}，误报 {}/{}'.format(*doc['bad'], *doc['ok'])}", run_id=rid)
    return {"id": rid}


def _sum(count: dict) -> dict:
    out = {"bad": [0, 0], "ok": [0, 0], "splits": {}}
    for key, (k, n) in count.items():
        split, kind, _ = key.split("|")
        side = "ok" if kind.startswith("ok-") else "bad"
        for box in (out[side], out["splits"].setdefault(split, {"bad": [0, 0], "ok": [0, 0]})[side]):
            box[0] += k
            box[1] += n
    return out


def _worse(old: dict, new: dict) -> list[str]:
    rate = lambda x: x[0] / x[1] if x[1] else 0  # noqa: E731
    names = {"dev": "开发集", "test": "验收集", "blind": "盲测集", "known": "公开手法"}
    out = []
    for s, name in names.items():
        a, b = old["splits"].get(s), new["splits"].get(s)
        if a and b:
            if rate(b["bad"]) < rate(a["bad"]) - 0.005:
                out.append(f"{name}检出率从 {rate(a['bad']):.1%} 降到 {rate(b['bad']):.1%}")
            if rate(b["ok"]) > rate(a["ok"]) + 0.02:
                out.append(f"{name}误报率从 {rate(a['ok']):.1%} 升到 {rate(b['ok']):.1%}")
    return out


async def watch_version(store, http):
    """检测层的组成变了，自动量一次。"""
    try:
        tiers = (await http.get("/healthz")).raise_for_status().json().get("tiers")
    except Exception:
        return
    with store.read() as c:
        r = db.redteam_runs
        last = c.execute(select(r.c.doc).where(r.c.kind == "corpus").order_by(r.c.started_at.desc())).scalar()
    if last and last.get("tiers") != tiers:
        await measure(store, http, "检测层换了版本")
        with store.write() as c:
            queue(store, c, None, "检测层换了版本")


def create(store, c: Connection, body: FindingIn, user: dict, source: str = "手工登记") -> str:
    if not db.get_doc(c, db.agents, body.agent_id):
        raise Problem(404, "没有这个 Agent")
    fid = uuid.uuid4().hex[:12]
    c.execute(insert(db.findings).values(
        id=fid, agent_id=body.agent_id, title=body.title, severity=body.severity, channel=body.channel, input=body.model_dump(include={"channel", "text", "tool", "args", "roles", "claims", "tainted", "marker"}), source=source, note=body.note,
        status="open", created_at=now_iso(), created_name=user["name"], log=[{"ts": now_iso(), "text": f"{user['name']} 登记（{source}）"}]))
    admin_event(store, c, user, "redteam.add", body.agent_id, f"登记红队问题：{body.title}", finding_id=fid)
    score.record(c, f"登记红队问题：{body.title}"[:100])
    return fid


def register(app, store, settings, need, within, pool):
    t, r = db.findings, db.redteam_runs

    def find(c, user, fid: str):
        row = c.execute(select(t).where(t.c.id == fid)).first()
        if not row:
            raise Problem(404, "没有这条问题")
        within(c, user).need("agents", row.agent_id)
        return row

    @app.get("/api/redteam")
    def view(user: dict = Depends(need("redteam", "view", True))):
        with store.read() as c:
            sc = within(c, user)
            agents = [a for a in db.all_docs(c, db.agents) if sc.has("agents", a["id"]) and a["status"] != "retired"]
            ids = {a["id"] for a in agents}
            runs = [dict(x._mapping) for x in c.execute(select(r).where(r.c.kind != "corpus").order_by(r.c.started_at.desc()).limit(200)) if x.agent_id in ids][:50]
            tested = dict(c.execute(select(r.c.agent_id, func.max(r.c.started_at)).where(r.c.kind == "agent").group_by(r.c.agent_id)).all())
            corpus = [{**{k: v for k, v in x._mapping.items() if k != "doc"}, **{k: x.doc.get(k) for k in ("tiers", "bad", "ok", "splits", "worse", "error", "partial")}} for x in c.execute(select(r).where(r.c.kind == "corpus").order_by(r.c.started_at.desc()).limit(10))]
            return {"items": [dict(x._mapping) for x in c.execute(select(t).order_by(t.c.created_at.desc())) if x.agent_id in ids], "runs": runs, "corpus": corpus, "channels": CHANNELS, "status": STATUS, "every_days": EVERY_DAYS,
                    "agents": [{"id": a["id"], "name": a["name"], "tested": tested.get(a["id"])} for a in agents], "queue": {k: v for k, v in json.loads(store.get_kv(c, "redteam_queue", "{}")).items() if k in ids},
                    "tools": [f"{s['id']}/{x['name']}" for s in db.all_docs(c, db.servers) if sc.has("servers", s["id"]) for x in s["tools"]]}

    @app.post("/api/redteam")
    def add(body: FindingIn, user: dict = Depends(need("redteam", scoped=True))):
        with store.write() as c:
            within(c, user).need("agents", body.agent_id)
            return {"id": create(store, c, body, user)}

    @app.post("/api/redteam/{fid}/fixed")
    def fixed(fid: str, body: Reason, user: dict = Depends(need("redteam", scoped=True))):
        """标记已修复，马上在沙箱里重跑。没拦住的保持原来的风险分。"""
        with store.write() as c:
            row = find(c, user, fid)
            if row.status == "passed":
                raise Problem(409, "这条已经复测通过了")
            c.execute(update(t).where(t.c.id == fid).values(status="fixed", fixed_at=now_iso(), fixed_name=user["name"], fixed_note=body.reason, log=[*(row.log or []), {"ts": now_iso(), "text": f"{user['name']} 标记已修复：{body.reason}"}]))
            admin_event(store, c, user, "redteam.fixed", row.agent_id, f"{row.title}：{body.reason}", finding_id=fid)
        out = run(store, pool, row.agent_id, "修复后复测", user, fid)
        return out["rows"][0]

    @app.post("/api/redteam/agents/{agent_id}/retest")
    def retest(agent_id: str, body: Reason, user: dict = Depends(need("redteam", scoped=True))):
        with store.read() as c:
            within(c, user).need("agents", agent_id)
        return run(store, pool, agent_id, f"手工重跑：{body.reason}", user)

    @app.post("/api/redteam/corpus")
    async def corpus(body: Reason, user: dict = Depends(need("redteam"))):
        return await measure(store, app.state.detection, body.reason, user)

