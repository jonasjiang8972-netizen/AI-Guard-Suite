"""事件中心（FR-55，前端 P-22，架构 §25）：发现、处置、复盘。

同一条链路上的告警合成一个事件。处置动作调用各模块现成的操作，这里只管选哪些、走哪条路、记下结果。
单条处置由有权限的人当场确认；批量处置按动作的配置分成直接执行、要流程审批、要标注三组。
"""
import json
import logging
import uuid
from datetime import UTC, datetime, timedelta

import httpx
from fastapi import Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, insert, select, update
from sqlalchemy.engine import Connection

from ..common import keyed_hash, now_iso
from . import db, nhi, notify, redteam, requests, service
from .service import Problem, admin_event

log = logging.getLogger("aigs.incidents")
STATUS = {"open": "待处理", "handling": "处置中", "recycling": "处置中，待确认回收", "closed": "已关闭"}
LEVELS = ["low", "medium", "high"]
VERDICT = {"attack": "确认是攻击", "misuse": "违规使用", "false_positive": "误报", "normal": "正常业务"}
CAUSES = {"rule_gap": "规则没覆盖到", "rule_loose": "规则还在观察", "over_grant": "权限给大了", "leaked": "凭据泄露", "tool": "工具或服务有问题", "human": "员工操作不当", "false": "规则太严", "other": "其他"}
WAYS = {"direct": "直接执行", "approval": "流程审批", "mark": "执行并标注"}
TASK_HOURS = 24


class Action(BaseModel):
    label: str
    fn: str  # 要有哪一项权限才能执行
    way: str  # 批量时默认怎么走
    high: bool
    effect: str


ACTIONS = {
    "block_task": Action(label="阻断会话", fn="alerts", way="direct", high=False, effect=f"这条链路后面的请求全部拒绝，{TASK_HOURS} 小时后自动解除"),
    "block_tool": Action(label="停用工具", fn="admission", way="mark", high=True, effect="所有 Agent 都不能再调用这个工具"),
    "suspend_agent": Action(label="冻结 Agent", fn="admission", way="mark", high=True, effect="这个 Agent 的全部调用立即拒绝，包括员工通过它发起的"),
    "revoke_agent": Action(label="吊销 Agent 令牌", fn="revoke", way="approval", high=True, effect="此前签发的令牌全部作废，换新令牌后恢复"),
    "revoke_user": Action(label="吊销员工授权", fn="revoke", way="approval", high=True, effect="他此前的登录全部作废，重新登录后恢复"),
    "recycle_credential": Action(label="停用凭据", fn="revoke", way="approval", high=True, effect="网关立即不再取用，用到它的调用会失败；在凭据产品里轮换后要回来确认"),
}


class RunIn(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=200)
    action: str
    reason: str = Field(min_length=2, max_length=500)


class PreviewIn(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=200)
    action: str


class CloseIn(BaseModel):
    verdict: str
    cause: str
    note: str = Field(min_length=2, max_length=2000)
    # 转成红队回归用例：内容要人填，审计里没有原文
    finding: redteam.FindingIn | None = None
    # 转成规则草稿：放行还是拦截
    draft: str = Field("", pattern="^(allow_log|block|)$")


class PlaybookIn(BaseModel):
    ways: dict[str, str]
    reason: str = Field(min_length=2, max_length=500)


class TicketIn(BaseModel):
    incident: str = Field(max_length=32)
    ticket: str = Field("", max_length=100)
    status: str = Field("", max_length=40)


def _ago(**kw) -> str:
    return (datetime.now(UTC) - timedelta(**kw)).isoformat()


def _say(row, text: str, who: str = "系统") -> list[dict]:
    return [*(row.log or []), {"ts": now_iso(), "by": who, "text": text}][-200:]


# ---------- 合并 ----------

def attach(store, c: Connection):
    """把还没归到事件里的告警归进去。同一条链路、还没关闭的算同一件事；没有链路编号的，各算各的。"""
    a, t = db.alerts, db.incidents
    for al in c.execute(select(a).where(a.c.incident_id.is_(None)).order_by(a.c.first_ts).limit(500)).all():
        now = None
        if al.trace_id:
            same = select(a.c.incident_id).where(a.c.trace_id == al.trace_id, a.c.incident_id.is_not(None))
            now = c.execute(select(t).where((t.c.trace_id == al.trace_id) | t.c.id.in_(same), t.c.status != "closed").limit(1)).first()
        if al.status not in ("open", "reviewing") and not now:  # 以前就处理完的，不再翻出来
            c.execute(update(a).where(a.c.id == al.id).values(incident_id=""))
            continue
        ev = {}
        if not now or not now.credential or not now.user_id:
            ev = c.execute(select(db.events.c.payload).where(db.events.c.trace_id == al.trace_id, db.events.c.id == al.event_id)).scalar() if al.trace_id and al.event_id else None
            ev = json.loads(ev) if ev else {}
        if not now:
            iid = uuid.uuid4().hex[:12]
            c.execute(insert(t).values(
                id=iid, trace_id=al.trace_id or "", title=al.title, level=al.risk or "medium", status="open", created_at=al.first_ts, updated_at=al.last_ts, app_id=al.app_id or "", agent_id=al.agent_id or "",
                user_id=str(ev.get("user_id") or ""), user_name=al.user_name or "", server=al.server or "", tool=al.tool or "", credential=str(ev.get("credential_ref") or ""), marks=[], log=[],
                push={"state": "queued", "what": "created"} if store.settings.ticket_url else None))
        else:
            iid, up = now.id, {"updated_at": max(now.updated_at, al.last_ts)}
            if LEVELS.index(al.risk or "medium") > LEVELS.index(now.level):
                up |= {"level": al.risk, "title": al.title}
            up |= {k: getattr(al, k) for k in ("server", "tool", "agent_id", "app_id") if not getattr(now, k) and getattr(al, k)}
            up |= {k: str(ev[v]) for k, v in (("credential", "credential_ref"), ("user_id", "user_id"), ("user_name", "user_name")) if not getattr(now, k) and ev.get(v)}
            c.execute(update(t).where(t.c.id == iid).values(**up))
        c.execute(update(a).where(a.c.id == al.id).values(incident_id=iid))
    # 同样的情况再次发生时只给原来那条告警加次数，这里让事件跟到最近一次：时间、级别，以及要阻断的是哪条链路
    for al in c.execute(select(a).join(t, t.c.id == a.c.incident_id).where(t.c.status != "closed", a.c.status.in_(["open", "reviewing"]), a.c.last_ts > t.c.updated_at).order_by(a.c.last_ts).limit(500)).all():
        x = c.execute(select(t).where(t.c.id == al.incident_id)).one()
        c.execute(update(t).where(t.c.id == x.id).values(updated_at=al.last_ts, trace_id=al.trace_id or x.trace_id, level=max(x.level, al.risk or "medium", key=LEVELS.index)))


# ---------- 处置 ----------

def ways(c: Connection) -> dict[str, str]:
    saved = (db.get_doc(c, db.settings, "playbook") or {}).get("ways") or {}
    return {k: saved.get(k, a.way) for k, a in ACTIONS.items()}


def target(c: Connection, x, action: str) -> tuple[str, str]:
    """这个动作对这条事件作用在谁身上。返回（对象, 做不了的原因）。"""
    if action == "block_task":
        return (x.trace_id, "") if x.trace_id else ("", "没有链路编号")
    if action in ("suspend_agent", "revoke_agent"):
        d = db.get_doc(c, db.agents, x.agent_id) if x.agent_id else None
        if not d:
            return "", "Agent 没有登记"
        return ("", "已经冻结或下线") if d["status"] != "active" and action == "suspend_agent" else (x.agent_id, "")
    if action == "revoke_user":
        return (x.user_id, "") if x.user_id else ("", "不是员工发起的")
    if action == "block_tool":
        s = db.get_doc(c, db.servers, x.server) if x.server else None
        tool = next((t for t in (s or {}).get("tools", []) if t["name"] == x.tool), None)
        return ("", "没有对应的登记工具") if not tool else ("", "工具已经封禁") if tool["status"] == "blocked" else (f"{x.server}/{x.tool}", "")
    row = c.execute(select(db.credentials).where(db.credentials.c.ref == x.credential, db.credentials.c.status == "active")).first() if x.credential else None
    return (row.id, "") if row else ("", "没有用到登记过的长期凭据，或已经停用")


def _do(store, c: Connection, x, action: str, tgt: str, actor: dict, reason: str, mark: bool):
    why, status, more = f"事件 {x.id}：{reason}", "handling", {}
    if action == "block_task":
        d = db.get_doc(c, db.settings, "blocked_tasks") or {}
        db.put_doc(c, db.settings, "blocked_tasks", {**{k: v for k, v in d.items() if v > now_iso()}, tgt: _ago(hours=-TASK_HOURS)})
        store.bump(c)
    elif action == "suspend_agent":
        db.put_doc(c, db.agents, tgt, {**db.get_doc(c, db.agents, tgt), "status": "suspended"})
        store.bump(c)
    elif action == "revoke_agent":
        nhi.revoke(store, c, "agent", tgt, actor, why)
    elif action == "revoke_user":
        nhi.revoke(store, c, "user", tgt, actor, why)
    elif action == "block_tool":
        sid, _, name = tgt.partition("/")
        s = db.get_doc(c, db.servers, sid)
        next(t for t in s["tools"] if t["name"] == name)["status"] = "blocked"
        db.put_doc(c, db.servers, sid, s)
        store.bump(c)
    else:
        nhi.recycle(store, c, tgt, actor, why)
        status, more = "recycling", {"waiting": [*(x.waiting or []), tgt]}
    a = ACTIONS[action]
    keep = "recycling" if x.status == "recycling" else status
    c.execute(update(db.incidents).where(db.incidents.c.id == x.id).values(
        status=keep, updated_at=now_iso(), first_handled_at=x.first_handled_at or now_iso(), marks=[*(x.marks or []), *([a.label] if mark and a.label not in (x.marks or []) else [])], log=_say(x, f"{a.label} {tgt}：{reason}", actor["name"]), **more))
    admin_event(store, c, actor, f"incident.{action}", tgt, f"{a.label}。{why}", incident_id=x.id)


def _get(c: Connection, iid: str):
    return c.execute(select(db.incidents).where(db.incidents.c.id == iid)).first()


def plan(c: Connection, rows, action: str, batch: bool) -> dict:
    """分成三组，外加做不了的。同一个对象只做一次，其余的跟着它。"""
    way, out, seen = ways(c)[action] if batch else "direct", {k: [] for k in (*WAYS, "skip")}, set()
    for x in rows:
        tgt, why = target(c, x, action)
        why = why or ("已经关闭" if x.status == "closed" else "和上面的是同一个对象" if tgt in seen else "")
        seen.add(tgt)
        out["skip" if why else way].append({"id": x.id, "title": x.title, "level": x.level, "target": tgt, "why": why})
    return out


def execute(store, todo: list[dict], action: str, actor: dict, reason: str, mark: bool) -> list[dict]:
    """逐条做，一条失败不影响别的。"""
    out = []
    for t in todo:
        try:
            with store.write() as c:
                x = _get(c, t["id"])
                tgt, why = target(c, x, action)
                if why or tgt != t["target"]:
                    raise Problem(409, why or "对象已经变了")
                _do(store, c, x, action, tgt, actor, reason, mark)
            out.append({**t, "ok": True})
        except Problem as e:
            out.append({**t, "ok": False, "why": str(e)})
    return out


def _approved(store, c: Connection, ch, actor: dict):
    """审批通过后在同一个事务里做完；已经变了的跳过，写进事件记录。"""
    p = ch.payload
    who = {"id": ch.author, "name": ch.author_name, "roles": []}
    for t in p["items"]:
        x = _get(c, t["id"])
        tgt, why = target(c, x, p["action"]) if x else ("", "事件没有了")
        if why or tgt != t["target"]:
            if x:
                c.execute(update(db.incidents).where(db.incidents.c.id == x.id).values(log=_say(x, f"{ACTIONS[p['action']].label}没有执行：{why or '对象已经变了'}", actor["name"])))
            continue
        _do(store, c, x, p["action"], tgt, who, f"{ch.reason}（{actor['name']} 批准）", True)


def _refused(store, c: Connection, ch, actor: dict, why: str):
    for t in ch.payload["items"]:
        if x := _get(c, t["id"]):
            c.execute(update(db.incidents).where(db.incidents.c.id == x.id).values(log=_say(x, f"{ACTIONS[ch.payload['action']].label}没有批准：{why}", actor["name"])))


requests.HANDLERS["respond"] = requests.Handler("批量处置", _approved, _refused)


def settle(store, c: Connection):
    """凭据确认回收之后，事件回到处置中；拖着没确认的由凭据那边提醒。被冻结的会话到期自动解除。"""
    t = db.incidents
    for x in c.execute(select(t).where(t.c.status == "recycling")).all():
        left = [i for i in x.waiting or [] if c.execute(select(db.credentials.c.status).where(db.credentials.c.id == i)).scalar() == "recycling"]
        if len(left) != len(x.waiting or []):
            c.execute(update(t).where(t.c.id == x.id).values(waiting=left, status="recycling" if left else "handling", log=_say(x, "凭据已确认回收" if not left else "部分凭据已确认回收")))
    a = db.alerts
    busy = select(a.c.incident_id).where(a.c.status.in_(["open", "reviewing"]), a.c.incident_id.is_not(None))
    for x in c.execute(select(t).where(t.c.status == "open", t.c.id.not_in(busy))).all():  # 在告警页逐条处理完的
        c.execute(update(t).where(t.c.id == x.id).values(status="closed", closed_at=now_iso(), closed_by="系统", first_handled_at=x.first_handled_at or now_iso(), log=_say(x, "相关告警都已处理，自动关闭")))
    d = db.get_doc(c, db.settings, "blocked_tasks") or {}
    if any(v <= now_iso() for v in d.values()):
        db.put_doc(c, db.settings, "blocked_tasks", {k: v for k, v in d.items() if v > now_iso()})
        store.bump(c)


# ---------- 推送到客户的工单系统 ----------

def ocsf(store, x, alerts: list, what: str) -> dict:
    """OCSF 1.x 的 Detection Finding（class_uid 2004）。"""
    sev = {"low": 2, "medium": 3, "high": 4}[x.level]
    return {
        "class_uid": 2004, "category_uid": 2, "type_uid": 200401 if what == "created" else 200403, "activity_id": 1 if what == "created" else 3, "severity_id": sev, "status_id": {"open": 1, "closed": 4}.get(x.status, 2),
        "time": int(datetime.fromisoformat(x.updated_at).timestamp() * 1000), "metadata": {"version": "1.3.0", "product": {"name": "AI Guard Suite", "vendor_name": "AIGS"}, "correlation_uid": x.trace_id, "tenant_uid": store.tenant},
        "finding_info": {"uid": x.id, "title": x.title, "created_time": int(datetime.fromisoformat(x.created_at).timestamp() * 1000), "analytic": {"name": alerts[0].rule_name if alerts else "", "uid": alerts[0].rule_id if alerts else "", "type_id": 1}},
        "actor": {"user": {"uid": x.user_id, "name": x.user_name}}, "resources": [{"type": k, "uid": v} for k, v in (("app", x.app_id), ("agent", x.agent_id), ("mcp_server", x.server), ("tool", x.tool)) if v],
        "unmapped": {"alerts": len(alerts), "verdict": VERDICT.get(x.verdict or "", ""), "link": notify.link(store, f"alerts/incidents/{x.id}")}}


async def deliver(store, transport=None) -> int:
    """一次推最多 20 条。对方没收下就过一会儿再试，最多试 8 次。"""
    s, t = store.settings, db.incidents
    if not s.ticket_url:
        return 0
    with store.read() as c:
        rows = [x for x in c.execute(select(t).where(t.c.push.is_not(None)).order_by(t.c.updated_at.desc()).limit(500)) if x.push.get("state") == "queued" and x.push.get("next", "") <= now_iso()][:20]
        todo = [(x, json.dumps(ocsf(store, x, c.execute(select(db.alerts).where(db.alerts.c.incident_id == x.id)).all(), x.push["what"]), ensure_ascii=False)) for x in rows]
    async with httpx.AsyncClient(timeout=10, transport=transport) as h:
        for x, body in todo:
            p = {**x.push, "tries": x.push.get("tries", 0) + 1}
            try:
                ts = str(int(datetime.now(UTC).timestamp()))
                r = await h.post(s.ticket_url, content=body.encode(), headers={"content-type": "application/json", "x-aigs-timestamp": ts, "x-aigs-signature": keyed_hash(s.ticket_secret, f"{ts}.{body}")})
                r.raise_for_status()
                try:
                    ticket = str((r.json() or {}).get("ticket") or "")[:100]
                except (ValueError, AttributeError):
                    ticket = ""
                p |= {"state": "sent", "at": now_iso(), "error": "", **({"ticket": ticket} if ticket else {})}
            except httpx.HTTPError as e:
                why = str(e.response.status_code) if isinstance(e, httpx.HTTPStatusError) else type(e).__name__
                p |= {"error": why, "next": _ago(seconds=-min(30 * 2 ** p["tries"], 3600)), **({"state": "failed"} if p["tries"] >= 8 else {})}
            with store.write() as c:
                # 推送期间事件可能又变了，那次改动要接着推
                now = _get(c, x.id).push or {}
                p = {**now, **p, **{k: now[k] for k in ("ticket", "ticket_status") if now.get(k) and now.get(k) != x.push.get(k)}}
                c.execute(update(t).where(t.c.id == x.id).values(push={**p, "state": "queued", "what": now["what"], "tries": 0} if now.get("seq") != x.push.get("seq") else p))
    return len(todo)


def _again(store, x) -> dict | None:
    return {**(x.push or {}), "state": "queued", "what": "updated", "tries": 0, "next": "", "seq": (x.push or {}).get("seq", 0) + 1} if store.settings.ticket_url else x.push


def register(app, store, settings, need, within):
    t, a = db.incidents, db.alerts

    def rows_of(c, user, ids) -> list:
        sc = within(c, user)
        got = {x.id: x for x in c.execute(select(t).where(t.c.id.in_(ids)))}
        if miss := [i for i in ids if i not in got or not sc.allows({"app_id": got[i].app_id, "agent_id": got[i].agent_id, "server": got[i].server})]:
            raise Problem(404, f"没有这条事件，或它不在你的范围里：{miss[0]}")
        return [got[i] for i in dict.fromkeys(ids)]

    def may(user, action: str):
        if action not in ACTIONS:
            raise Problem(422, "没有这个动作")
        got = user["access"].scope(ACTIONS[action].fn, "edit")
        if got is False:
            raise Problem(403, f"你的角色不能{ACTIONS[action].label}")
        if got is not None and action in ("revoke_user", "revoke_agent", "recycle_credential"):
            raise Problem(403, "这个动作影响整个平台，要由管全部范围的人来做")

    @app.get("/api/incidents")
    def view(status: str = "", user: dict = Depends(need("alerts", "view", True))):
        with store.read() as c:
            sc, w = within(c, user), ways(c)
            q = select(t).order_by(t.c.updated_at.desc()).limit(1000)
            q = q.where(t.c.status == status) if status else q
            rows = [x for x in c.execute(q.where(*sc.cond(t)))]
            n = dict(c.execute(select(a.c.incident_id, func.count()).where(a.c.incident_id.in_([x.id for x in rows])).group_by(a.c.incident_id)).all()) if rows else {}
            rows.sort(key=lambda x: (x.status == "closed", -LEVELS.index(x.level)))
            can = [k for k, v in ACTIONS.items() if user["access"].scope(v.fn, "edit") is not False]
            return {"items": [{**x._mapping, "log": None, "alerts": n.get(x.id, 0)} for x in rows], "status": STATUS, "actions": {k: {**v.model_dump(), "way": w[k]} for k, v in ACTIONS.items()}, "can": can, "ways": WAYS, "verdicts": VERDICT, "causes": CAUSES,
                    "channels": redteam.CHANNELS, "ticket": bool(settings.ticket_url)}

    @app.get("/api/incidents/{iid}")
    def one(iid: str, user: dict = Depends(need("alerts", "view", True))):
        with store.read() as c:
            x = rows_of(c, user, [iid])[0]
            wait = [dict(r._mapping) for r in c.execute(select(db.credentials.c.id, db.credentials.c.name, db.credentials.c.ref, db.credentials.c.status, db.credentials.c.verified, db.credentials.c.check_result, db.credentials.c.checked_at).where(db.credentials.c.id.in_(x.waiting or [])))]
            return {**x._mapping, "alerts": [dict(r._mapping) for r in c.execute(select(a).where(a.c.incident_id == iid).order_by(a.c.last_ts.desc()).limit(200))], "credentials": wait, "targets": {k: dict(zip(("target", "why"), target(c, x, k), strict=True)) for k in ACTIONS}}

    @app.post("/api/incidents/preview")
    def preview(body: PreviewIn, user: dict = Depends(need("alerts", scoped=True))):
        may(user, body.action)
        with store.read() as c:
            return {"groups": plan(c, rows_of(c, user, body.ids), body.action, len(set(body.ids)) > 1), "effect": ACTIONS[body.action].effect, "high": ACTIONS[body.action].high}

    @app.post("/api/incidents/run")
    def run(body: RunIn, user: dict = Depends(need("alerts", scoped=True))):
        may(user, body.action)
        with store.read() as c:
            g = plan(c, rows_of(c, user, body.ids), body.action, len(set(body.ids)) > 1)
        done = execute(store, g["direct"], body.action, user, body.reason, False) + execute(store, g["mark"], body.action, user, body.reason, True)
        cid = ""
        if g["approval"]:
            act = ACTIONS[body.action]
            with store.write() as c:
                cid = requests.submit(store, c, "respond", body.action, f"批量处置：{act.label} {len(g['approval'])} 项", [["动作", act.label], ["影响", act.effect], ["对象", "、".join(x["target"] for x in g["approval"])[:800]]], {"action": body.action, "items": g["approval"]}, user, body.reason)
                for x in g["approval"]:
                    row = _get(c, x["id"])
                    c.execute(update(t).where(t.c.id == row.id).values(status="handling" if row.status == "open" else row.status, log=_say(row, f"提交审批：{act.label} {x['target']}", user["name"])))
        return {"done": done, "approval": g["approval"], "change_id": cid, "skip": g["skip"]}

    @app.post("/api/incidents/{iid}/close")
    def close(iid: str, body: CloseIn, user: dict = Depends(need("alerts", scoped=True))):
        if body.verdict not in VERDICT or body.cause not in CAUSES:
            raise Problem(422, "请选结论和根因")
        out: dict = {}
        with store.write() as c:
            x = rows_of(c, user, [iid])[0]
            if x.status == "closed":
                raise Problem(409, "已经关闭")
            if x.status == "recycling":
                raise Problem(409, "停用的凭据还没有确认回收，确认后才能关闭")
            if x.level == "high" and user["access"].scope("admission", "edit") is False:
                raise Problem(403, "高风险事件由安全管理员关闭")
            mine = c.execute(select(a).where(a.c.incident_id == iid, a.c.status.in_(["open", "reviewing"]))).all()
            if body.finding:
                if user["access"].scope("redteam", "edit") is False:
                    raise Problem(403, "你的角色不能登记红队问题")
                within(c, user).need("agents", body.finding.agent_id)
                out["finding"] = redteam.create(store, c, body.finding, user, f"事件 {iid}")
            if body.draft:
                if user["access"].scope("rules", "edit") is not None:
                    raise Problem(403, "你的角色不能写规则")
                src = next((r for r in c.execute(select(a).where(a.c.incident_id == iid).order_by(a.c.last_ts.desc())) if r.rule_id), None)
                if not src:
                    raise Problem(409, "这条事件不是规则命中的，生成不了规则建议")
                out["rule"] = service.draft_from_alert(store, c, src.id, body.draft, user)
            state = {"attack": "attack", "false_positive": "false_positive"}.get(body.verdict, "closed")
            c.execute(update(a).where(a.c.id.in_([r.id for r in mine])).values(status=state, handling={"attack": "block", "misuse": "block"}.get(body.verdict, "allow_log"), handled_by=user["name"], handled_at=now_iso(), note=body.note[:500]))
            c.execute(update(t).where(t.c.id == iid).values(status="closed", verdict=body.verdict, cause=body.cause, cause_note=body.note, closed_at=now_iso(), closed_by=user["name"], updated_at=now_iso(), first_handled_at=x.first_handled_at or now_iso(),
                                                          log=_say(x, f"关闭：{VERDICT[body.verdict]}，根因：{CAUSES[body.cause]}。{body.note}", user["name"]), push=_again(store, x)))
            admin_event(store, c, user, "incident.close", iid, f"{x.title}：{VERDICT[body.verdict]}，根因：{CAUSES[body.cause]}。{body.note}", incident_id=iid)
        return {"ok": True, **out}

    @app.post("/api/playbook")
    def playbook(body: PlaybookIn, user: dict = Depends(need("playbook"))):
        if set(body.ways) - set(ACTIONS) or set(body.ways.values()) - set(WAYS):
            raise Problem(422, "动作或走法不认识")
        with store.write() as c:
            old = ways(c)
            db.put_doc(c, db.settings, "playbook", {"ways": {**old, **body.ways}})
            admin_event(store, c, user, "playbook.save", "playbook", "；".join(f"{ACTIONS[k].label}：{WAYS[old[k]]} → {WAYS[v]}" for k, v in body.ways.items() if old[k] != v) + f"。{body.reason}")
        return {"ok": True}

    @app.post("/hooks/tickets")
    def hook(body: TicketIn, x_aigs_ticket_token: str = Header("")):
        """客户的工单系统把工单编号和状态写回来。只改显示用的字段，关闭事件仍要人来填根因。"""
        import hmac
        if not settings.ticket_url or not settings.ticket_secret or not hmac.compare_digest(x_aigs_ticket_token.encode(), keyed_hash(settings.ticket_secret, "callback").encode()):
            raise HTTPException(401, "令牌不正确")
        with store.write() as c:
            x = _get(c, body.incident)
            if not x:
                raise Problem(404, "没有这条事件")
            c.execute(update(t).where(t.c.id == x.id).values(push={**(x.push or {}), **({"ticket": body.ticket} if body.ticket else {}), "ticket_status": body.status}, log=_say(x, f"工单 {body.ticket or (x.push or {}).get('ticket', '')}：{body.status}", "工单系统")))
        return {"ok": True}
