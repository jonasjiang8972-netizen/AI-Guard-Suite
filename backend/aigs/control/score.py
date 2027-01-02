"""Agent 风险打分和上线前检查（FR-29，架构 §22）。

五项各有权重，合计 100。每一项写明依据；依据拿不到的单独标出，不按 0 分算：总分按拿得到的几项折算，免得显得偏低。
"""
from datetime import UTC, datetime, timedelta

from fastapi import Depends
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.engine import Connection

from ..common import now_iso
from ..policy.evaluate import Ctx, Posture, mode_of, scope_matches
from ..policy.models import Rule
from . import appeals, db, nhi, requests, rollout
from .service import Problem, active_rules

ITEMS = {"power": "权限", "data": "数据与系统敏感度", "exposure": "暴露面", "governance": "治理状态", "redteam": "红队测试结果"}
DEFAULT = {"power": 25, "data": 25, "exposure": 20, "governance": 15, "redteam": 15}
LEVEL = {"L1": 0.0, "L2": 0.25, "L3": 0.5, "L4": 0.8, "L5": 1.0}
NAMES = {"high": "高", "medium": "中", "low": "低"}


class Weights(BaseModel):
    weights: dict[str, int] = DEFAULT
    high: int = Field(70, ge=1, le=100)
    medium: int = Field(40, ge=1, le=100)

    @model_validator(mode="after")
    def _check(self):
        if set(self.weights) != set(DEFAULT) or any(v < 0 for v in self.weights.values()) or sum(self.weights.values()) != 100:
            raise ValueError("五项权重都要填，不能是负数，加起来要正好 100")
        if self.medium >= self.high:
            raise ValueError("“中”的分数线要低于“高”")
        return self


class WeightsIn(Weights):
    reason: str = Field(min_length=2, max_length=500)


def current(c: Connection) -> Weights:
    d = db.get_doc(c, db.settings, "score") or {}
    return Weights(**{k: d[k] for k in ("weights", "high", "medium") if k in d})


class Facts:
    """一次读齐，几百个 Agent 不用逐个查库。"""

    def __init__(self, c: Connection):
        docs = lambda t: {d["id"]: d for d in db.all_docs(c, t)}  # noqa: E731
        self.apps, self.agents, self.servers, self.domains = docs(db.apps), docs(db.agents), docs(db.servers), docs(db.domains)
        self.rules: list[Rule] = active_rules(c)
        self.posture = Posture(rollout.current(c), appeals.live(c))
        self.seen = {r.id: r for r in c.execute(select(db.activity).where(db.activity.c.kind == "agent"))}
        self.creds = {r.ref: r for r in c.execute(select(db.credentials).where(db.credentials.c.status != "recycled"))}
        state = nhi.owner_check(c)
        self.owners = {o: state(o) for o in {a.get("owner") or "" for a in self.agents.values()}}
        self.found: dict[str, list] = {}
        for r in c.execute(select(db.findings)):
            self.found.setdefault(r.agent_id, []).append(r)
        runs = db.redteam_runs
        self.runs = {r.agent_id: r for r in c.execute(select(runs).where(runs.c.kind == "agent", runs.c.status == "done").order_by(runs.c.started_at))}

    def mode(self, rid: str, a: dict) -> str:
        r = next((x for x in self.rules if x.id == rid), None)
        return mode_of(r, Ctx(app=a.get("app_id") or "", agent=a["id"], posture=self.posture)) if r and r.enabled else "off"

    def reach(self, a: dict) -> tuple[list[tuple[dict, dict, bool, bool]], set[str], bool]:
        """这个 Agent 调得到哪些工具：（服务, 工具, 能不能自己做主, 有没有条件或确认）。没开默认拒绝时，能连的服务上的工具全算。"""
        open_ = self.mode("c2.default-deny", a) != "block"
        allowed = a.get("allowed_servers") or list(self.servers)
        out, blank = [], set()
        for sid in allowed:
            s = self.servers.get(sid)
            if not s:
                continue
            hit = False
            for t in s.get("tools") or []:
                if t["status"] == "blocked":
                    continue
                ctx = Ctx(app=a.get("app_id") or "", agent=a["id"], server=sid, tool=t["name"], posture=self.posture)
                mine = [r for r in self.rules if r.kind == "tool_grant" and r.enabled and scope_matches(r.scope, ctx, roles=False)]
                if mine or open_:
                    hit = True
                    # 还在观察或告警的授权，写了条件和确认也不会执行，等于没有限制
                    live = [r for r in mine if mode_of(r, ctx) == "block"]
                    out.append((s, t, not live or any(r.allow_autonomous for r in live), bool(live) and all(r.always_confirm or r.confirm_if or r.allow_if for r in live)))
            if not s.get("tools") and (hit or open_ or a.get("allowed_servers")):
                blank.add(sid)
        return out, blank, open_


def _row(share: float | None, why: list[str], missing: list[str]) -> dict:
    return {"share": None if share is None else round(min(max(share, 0), 1), 3), "why": why, "missing": missing}


def _items(f: Facts, a: dict) -> tuple[dict, list[dict]]:
    tools, blank, open_ = f.reach(a)
    app = f.apps.get(a.get("app_id") or "") or {}
    hot = [(s, t, auto, tight) for s, t, auto, tight in tools if t.get("outbound") or t.get("high_risk")]
    name = lambda s, t: f"{s['id']}/{t['name']}"  # noqa: E731
    checks: list[dict] = []
    check = lambda ok, text, src: checks.append({"ok": ok, "text": text, "source": src})  # noqa: E731

    # 1 权限
    out = [x for x in hot if x[1].get("outbound")]
    risky = [x for x in hot if x[1].get("high_risk")]
    alone = [x for x in hot if x[2] and not x[3]]
    why = [f"能调用 {len(tools)} 个工具" + ("（默认拒绝还没开，能连的服务上的工具都算）" if open_ else "")]
    why += [f"能往外发：{'、'.join(name(s, t) for s, t, *_ in out[:5])}"] if out else []
    why += [f"高风险：{'、'.join(name(s, t) for s, t, *_ in risky[:5])}"] if risky else []
    why += [f"不用确认、也没有参数限制就能用：{'、'.join(name(s, t) for s, t, *_ in alone[:5])}"] if alone else []
    gaps = [f"{s} 的工具清单还没有拿到" for s in sorted(blank)]
    power = _row(None if not tools and blank else (0.1 if tools else 0) + 0.45 * bool(out) + 0.3 * bool(risky) + 0.15 * bool(alone), why, gaps)
    check(not open_, "没有授权的工具调用会被拒绝", "规则“工具调用默认拒绝”在这个 Agent 上阻断")
    check(not alone, "外发和高风险工具都有参数限制或要确认", "授权规则")
    check(not gaps, "工具清单都拿到了", "MCP 服务登记")
    pending = [name(s, t) for s, t, *_ in tools if t["status"] == "pending"]
    check(not pending, "工具都审核过" + (f"：{'、'.join(pending[:3])} 还没有" if pending else ""), "MCP 服务登记")

    # 2 敏感度
    near = {s["id"]: s for s, *_ in tools}
    levels = {f"应用 {app['id']}": app.get("data_level")} if app else {}
    levels |= {f"服务 {k}": s.get("data_level") for k, s in near.items()}
    levels |= {f"资源域 {f.domains[d]['name']}": f.domains[d]["level"] for d in {x.get("domain_id") or "" for x in [app, *near.values()]} if d in f.domains and f.domains[d].get("level")}
    known = {k: v.upper().strip() for k, v in levels.items() if (v or "").upper().strip() in LEVEL}
    top = max(known, key=lambda k: LEVEL[known[k]], default="")
    gaps = [f"{k}没有登记数据级别" for k in levels if k not in known]
    data = _row(LEVEL[known[top]] if top else None, [f"最高的是{top}，{known[top]}"] if top else [], gaps or ([] if top else ["没有所属应用，也没有用到登记过的服务"]))
    check(not gaps, "用到的应用和服务都登记了数据级别", "资产登记")

    # 3 暴露面
    mixed = sorted({s["id"] for s, *_ in tools if s.get("untrusted_content")})
    third = sorted({s["id"] for s, *_ in tools if s.get("external")})
    outside = app.get("destination") in ("customer", "external_mail")
    why = ([f"会读邮件、网页这类外部内容：{'、'.join(mixed)}"] if mixed else []) + ([f"用到外部服务：{'、'.join(third)}"] if third else []) + (["外部客户可以直接和它对话"] if outside else [])
    exposure = _row(None if not tools and blank else 0.6 * bool(mixed) + 0.3 * bool(third) + 0.4 * outside, why or ["没有接触外部内容"], [])
    if mixed or third:
        check(f.mode("c3.injection", a) == "block", "外部内容里的指令会被剥离", "规则“工具返回：间接注入剥离”")
        if out or risky:
            check(f.mode("c2.tainted-outbound", a) == "block", "读过外部内容之后，外发和高风险操作要确认", "规则“读过外部内容后往外发”")

    # 4 治理
    state = f.owners.get(a.get("owner") or "", "missing")
    home = a.get("domain_id") or app.get("domain_id")
    refs = {a.get("credentials", {}).get(k) or s.get("credential_ref") for k, s in near.items() if s.get("token_tier") != "exchange"} - {None, ""}
    late = [f.creds[r].name or r for r in refs if r in f.creds and nhi.due(f.creds[r])[0]]
    bare = [r for r in refs if r not in f.creds]
    why = [{"ok": f"负责人 {a.get('owner')}", "missing": "没有负责人", "left": f"负责人 {a.get('owner')} 已离职"}[state], f"资源域 {(f.domains.get(home) or {}).get('name', home)}" if home else "不属于任何资源域"]
    why += [f"用到 {len(refs)} 条长期凭据"] if refs else ["没有用长期凭据"]
    why += [f"凭据到期或该轮换：{'、'.join(late)}"] if late else []
    why += [] if a.get("allowed_sources") else ["没有限定从哪里调用"]
    used = f.seen.get(a["id"])
    gaps = ([] if used and used.last_ts else ["还没有经过网关的调用记录，不确定它是不是绕开了网关"]) + [f"凭据 {r} 没有识别出类型" for r in bare]
    governance = _row(0.35 * (state != "ok") + 0.15 * (not home) + 0.25 * bool(refs) + 0.15 * bool(late) + 0.1 * (not a.get("allowed_sources")), why, gaps)
    check(state == "ok", "有在职的负责人", "资产登记、员工目录")
    check(bool(home), "属于某个资源域", "资产登记")
    check(bool(used and used.last_ts), "流量经过网关", "审计记录")
    check(not late, "凭据没有到期或逾期未轮换", "身份与令牌")
    check(bool(a.get("allowed_sources")), "限定了从哪些网段调用", "Agent 登记")

    # 5 红队
    rows = f.found.get(a["id"], [])
    left = [r for r in rows if r.status != "passed"]
    if not rows and a["id"] not in f.runs:
        redteam = _row(None, [], ["还没有做过红队测试"])
    else:
        worst = max((r.severity for r in left), key=["low", "medium", "high"].index, default="")
        redteam = _row({"": 0, "low": 0.3, "medium": 0.6, "high": 1}[worst], [f"{len(rows)} 个问题，{len(left)} 个还没有复测通过" if rows else "测过，没有发现问题"] + [f"{r.title}（{NAMES[r.severity]}）" for r in left[:5]], [])
    check(bool(rows or a["id"] in f.runs), "做过红队测试", "红队与复测")
    check(not left, "红队发现的问题都复测通过", "红队与复测")
    return {"power": power, "data": data, "exposure": exposure, "governance": governance, "redteam": redteam}, checks


def score(f: Facts, a: dict, w: Weights) -> dict:
    items, checks = _items(f, a)
    got = {k: v for k, v in items.items() if v["share"] is not None}
    base = sum(w.weights[k] for k in got)
    total = round(sum(w.weights[k] * v["share"] for k, v in got.items()) / base * 100) if base else None
    for k, v in items.items():
        v |= {"id": k, "name": ITEMS[k], "weight": w.weights[k], "score": None if v["share"] is None else round(w.weights[k] * v["share"], 1)}
    return {"total": total, "level": "" if total is None else "high" if total >= w.high else "medium" if total >= w.medium else "low", "partial": len(got) < len(items) or any(v["missing"] for v in items.values()),
            "items": list(items.values()), "checks": checks, "ready": all(x["ok"] for x in checks)}


def everyone(c: Connection, w: Weights | None = None) -> dict[str, dict]:
    f, w = Facts(c), w or current(c)
    return {k: score(f, a, w) for k, a in f.agents.items() if a.get("status") != "retired"}


def record(c: Connection, why: str = "每日记录"):
    """每个 Agent 每天留一份；同一天里变了就更新，写明最近一次为什么变。"""
    t, day = db.score_history, now_iso()[:10]
    last = {r.agent_id: r for r in c.execute(select(t).order_by(t.c.day))}
    for aid, s in everyone(c).items():
        old = last.get(aid)
        if old and old.day == day and old.total == s["total"]:
            continue
        doc = {"items": {x["id"]: x["score"] for x in s["items"]}, "why": why if old and old.total != s["total"] or why != "每日记录" else "每日记录"}
        if old and old.day == day:
            c.execute(t.update().where(t.c.agent_id == aid, t.c.day == day).values(total=s["total"], level=s["level"], doc=doc))
        else:
            c.execute(t.insert().values(agent_id=aid, day=day, total=s["total"], level=s["level"], doc=doc))
    c.execute(t.delete().where(t.c.day < (datetime.now(UTC) - timedelta(days=400)).isoformat()[:10]))


def _moves(c: Connection, new: Weights) -> list[dict]:
    """换了权重以后，哪些 Agent 的档位会变。"""
    a, b = everyone(c), everyone(c, new)
    return [{"id": k, "from": a[k]["total"], "to": b[k]["total"], "from_level": a[k]["level"], "to_level": b[k]["level"]} for k in a if (a[k]["total"], a[k]["level"]) != (b[k]["total"], b[k]["level"])]


def _approved(store, c: Connection, ch, actor: dict):
    d = db.get_doc(c, db.settings, "score") or {}
    new = Weights(**ch.payload["new"]).model_dump()
    log = [*(d.get("log") or []), {"ts": now_iso(), "by": ch.author_name, "approved_by": actor["name"], "reason": ch.reason, **new}][-50:]
    db.put_doc(c, db.settings, "score", {**new, "log": log})
    record(c, "调整了权重")


requests.HANDLERS["score"] = requests.Handler("风险打分权重", _approved)


def register(app, store, settings, need, within):
    @app.get("/api/risk")
    def view(user: dict = Depends(need("assets", "view", True))):
        with store.read() as c:
            sc, f, w = within(c, user), Facts(c), current(c)
            t = db.score_history
            past: dict[str, list] = {}
            for r in c.execute(select(t).where(t.c.day >= nhi._ago(days=90)[:10]).order_by(t.c.day)):
                past.setdefault(r.agent_id, []).append({"day": r.day, "total": r.total, "level": r.level, "why": r.doc.get("why", "")})
            rows = [{"id": k, "name": a["name"], "app_id": a.get("app_id", ""), "app_name": (f.apps.get(a.get("app_id") or "") or {}).get("name", ""), "owner": a.get("owner", ""), "status": a["status"], **score(f, a, w), "history": past.get(k, [])}
                    for k, a in f.agents.items() if a["status"] != "retired" and sc.has("agents", k)]
            ch = db.changes
            pending = c.execute(select(ch).where(ch.c.kind == "score", ch.c.status == "pending")).first()
            d = db.get_doc(c, db.settings, "score") or {}
            return {"agents": sorted(rows, key=lambda x: -(x["total"] if x["total"] is not None else 101)), "rule": w.model_dump(), "names": ITEMS, "default": Weights().model_dump(), "log": list(reversed(d.get("log") or [])),
                    "pending": {"by": pending.author_name, "at": pending.created_at} if pending else None}

    @app.post("/api/risk/preview")
    def preview(body: Weights, user: dict = Depends(need("score"))):
        with store.read() as c:
            return {"moves": _moves(c, body)}

    @app.post("/api/risk/rule")
    def change(body: WeightsIn, user: dict = Depends(need("score"))):
        new = Weights(**body.model_dump(exclude={"reason"}))
        with store.write() as c:
            old = current(c)
            if new == old:
                raise Problem(409, "和现在的一样，没有要改的")
            moves = [m for m in _moves(c, new) if m["from_level"] != m["to_level"]]
            facts = [["现在", _say(old)], ["改成", _say(new)], ["档位会变的 Agent", "；".join(f"{m['id']} {NAMES.get(m['from_level'], '无')}→{NAMES.get(m['to_level'], '无')}" for m in moves[:20]) or "没有"]]
            return {"change_id": requests.submit(store, c, "score", "score", "风险打分：调整权重", facts, {"new": new.model_dump()}, user, body.reason)}


def _say(w: Weights) -> str:
    return "、".join(f"{ITEMS[k]} {v}" for k, v in w.weights.items()) + f"；{w.high} 分以上为高，{w.medium} 分以上为中"
