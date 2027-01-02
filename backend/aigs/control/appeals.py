"""误拦申诉（P-06）。被拦的人自己能提，处理分三种：临时放行（要流程审批、到期自动恢复）、转为策略调整、维持拦截。"""
import json
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import Depends
from pydantic import BaseModel, Field
from sqlalchemy import func, insert, or_, select, update
from sqlalchemy.engine import Connection

from ..common import now_iso
from ..policy.models import Exemption
from . import access, db, dlp, notify, requests
from .service import Problem, active_rules, admin_event

IMPACT = {"high": ("影响业务", 4), "normal": ("有不便", 24)}  # 多少小时内要给出处理
STATUS = {"open": "待处理", "waiting": "临时放行等审批", "allowed": "已临时放行", "adjust": "转为策略调整", "upheld": "维持拦截"}
MAX_HOURS = 168
MAX_OPEN = 20


class AppealIn(BaseModel):
    event_id: str = Field(pattern=r"^[0-9a-f]{8,64}$")
    impact: str = Field("normal", pattern="^(high|normal)$")
    note: str = Field(min_length=2, max_length=500)


class SettleIn(BaseModel):
    action: str = Field(pattern="^(allow|adjust|uphold)$")
    hours: int = Field(24, ge=1, le=MAX_HOURS)
    # 放行给整个应用，不只给申诉的人。认不出是谁发起的请求只能这样放
    whole_app: bool = False
    reply: str = Field(min_length=2, max_length=500)


def _later(h: float) -> str:
    return (datetime.now(UTC) + timedelta(hours=h)).isoformat()


def live(c: Connection) -> list[Exemption]:
    t = db.exemptions
    return [Exemption(id=r.id, rule_id=r.rule_id, app_id=r.app_id, user_id=r.user_id or "", until=r.until)
            for r in c.execute(select(t).where(t.c.ended_at.is_(None), t.c.until > now_iso()))]


def _approved(store, c: Connection, ch, actor: dict):
    """到期时间从批下来的时候算。"""
    p, t = ch.payload, db.appeals
    until = _later(p["hours"])
    c.execute(insert(db.exemptions).values(id=uuid.uuid4().hex[:12], appeal_id=p["appeal"], rule_id=p["rule_id"], app_id=p["app_id"], user_id=p["user_id"], until=until, created_at=now_iso()))
    c.execute(update(t).where(t.c.id == p["appeal"]).values(status="allowed", handled_at=now_iso()))
    c.execute(update(t).where(t.c.id == p["appeal"]).values(reply=func.coalesce(t.c.reply, "") + f"（已批准，{p['hours']} 小时内有效）"))


def _refused(store, c: Connection, ch, actor: dict, why: str):
    t = db.appeals
    c.execute(update(t).where(t.c.id == ch.payload["appeal"]).values(status="open", change_id=None, reply=f"临时放行没有批准：{why}"))


requests.HANDLERS["exempt"] = requests.Handler("误拦临时放行", _approved, _refused)


def expire(store, c: Connection):
    """到期的收回；超过时限没处理的提醒一次。"""
    t, x = db.appeals, db.exemptions
    done = c.execute(select(x).where(x.c.ended_at.is_(None), x.c.until <= now_iso())).all()
    for r in done:
        c.execute(update(x).where(x.c.id == r.id).values(ended_at=now_iso(), ended_by="到期"))
        admin_event(store, c, {"id": "system", "name": "系统", "roles": []}, "exempt.end", r.rule_id, f"临时放行到期，{r.app_id} 恢复按规则处理", change_id=r.appeal_id)
    if done:
        store.bump(c)
    for r in c.execute(select(t).where(t.c.status == "open", t.c.late.is_(False), t.c.due_at < now_iso())).all():
        c.execute(update(t).where(t.c.id == r.id).values(late=True))
        notify.to_role(store, c, "secadmin", "误拦申诉超过时限还没处理", [["申诉", r.id], ["应用", r.app_id], ["规则", r.rule_name or ""], ["影响", IMPACT[r.impact][0]]], "alerts/appeals")


def register(app, store, settings, need, person, within):
    def event_of(c: Connection, eid: str) -> dict:
        """页面上给的编号是前 12 位，也认完整的。"""
        e = db.events
        since = (datetime.now(UTC) - timedelta(days=7)).isoformat()
        # 编号没有单独的索引：只在最近 7 天、真的被拦或被改过的记录里找，量不大
        rows = c.execute(select(e.c.payload).where(e.c.effect != "passed", e.c.effect.in_(["blocked", "modified", "fail_closed"]), e.c.ts >= since, e.c.id >= eid, e.c.id < eid + "g").limit(2)).scalars().all()
        if len(rows) != 1:
            raise Problem(404, "没有找到这次拦截。编号要完整，而且只能申诉 7 天以内的")
        return json.loads(rows[0])

    def show(r) -> dict:
        left = (datetime.fromisoformat(r.due_at) - datetime.now(UTC)).total_seconds() / 60
        return {**dict(r._mapping), "status_text": STATUS[r.status], "impact_text": IMPACT[r.impact][0], "left_minutes": round(left) if r.status in ("open", "waiting") else None}

    @app.post("/api/appeals/mine")
    def ask(body: AppealIn, user: dict = Depends(person)):
        t = db.appeals
        with store.write() as c:
            e = event_of(c, body.event_id)
            sc = user["access"].scope("appeals", "view")
            if e.get("user_id") != user["id"] and (sc is False or not access.Scope(c, sc).allows(e)):
                raise Problem(404, "没有找到这次拦截。编号要完整，而且只能申诉 7 天以内的")  # 不透露别人的编号存不存在
            if c.execute(select(t.c.id).where(t.c.event_id == e["id"])).first():
                raise Problem(409, "这次拦截已经有人申诉过")
            if (c.execute(select(func.count()).select_from(t).where(t.c.user_id == user["id"], t.c.status.in_(["open", "waiting"]))).scalar() or 0) >= MAX_OPEN:
                raise Problem(429, "你还有太多没处理完的申诉，请等处理结果")
            hit = next((h for h in e.get("hits") or [] if h.get("enforced")), {})
            aid = uuid.uuid4().hex[:12]
            c.execute(insert(t).values(
                id=aid, status="open", event_id=e["id"], trace_id=e.get("trace_id"), app_id=e.get("app_id") or "", agent_id=e.get("agent_id") or "", server=e.get("server") or "", checkpoint=e.get("checkpoint") or "",
                rule_id=hit.get("rule_id") or e.get("rule_id") or "", rule_name=hit.get("rule_name") or e.get("rule_name") or "", excerpt=e.get("excerpt") or e.get("detail") or "", user_id=user["id"], user_name=user["name"],
                impact=body.impact, note=body.note, created_at=now_iso(), due_at=_later(IMPACT[body.impact][1]), late=False))
            admin_event(store, c, user, "appeal.create", aid, f"申诉误拦（{IMPACT[body.impact][0]}）：{body.note}", trace_id=e.get("trace_id"))
            notify.to_role(store, c, "secadmin", "有人申诉误拦", [["申诉人", user["name"]], ["应用", e.get("app_id") or e.get("server") or ""], ["影响", IMPACT[body.impact][0]], ["说明", body.note]], "alerts/appeals")
        return {"id": aid}

    @app.get("/api/appeals/mine")
    def mine(user: dict = Depends(person)):
        """只给结果，不给命中的规则：知道规则细节就知道怎么绕。"""
        t = db.appeals
        with store.read() as c:
            return [{k: x[k] for k in ("id", "status", "status_text", "app_id", "impact_text", "note", "created_at", "due_at", "left_minutes", "reply", "trace_id")}
                    for x in map(show, c.execute(select(t).where(t.c.user_id == user["id"]).order_by(t.c.created_at.desc()).limit(50)))]

    @app.get("/api/appeals")
    def listing(user: dict = Depends(need("appeals", "view", True))):
        t, x = db.appeals, db.exemptions
        with store.read() as c:
            sc = within(c, user)
            cond = [] if sc.all else [or_(t.c.app_id.in_(sc.apps), t.c.agent_id.in_(sc.agents), t.c.server.in_(sc.servers))]
            rows = [show(r) for r in c.execute(select(t).where(*cond).order_by(t.c.created_at.desc()).limit(300))]
            known = {r["id"] for r in rows}
            return {"items": rows, "exemptions": [dict(r._mapping) for r in c.execute(select(x).order_by(x.c.created_at.desc()).limit(100)) if r.appeal_id in known]}

    @app.post("/api/appeals/{aid}/decision")
    def settle(aid: str, body: SettleIn, user: dict = Depends(need("appeals", "edit", True))):
        t = db.appeals
        with store.write() as c:
            r = c.execute(select(t).where(t.c.id == aid)).first()
            sc = within(c, user)
            if not r or not sc.allows(dict(r._mapping)):
                raise Problem(404, "没有这条申诉")
            if r.status != "open":
                raise Problem(409, f"这条申诉现在是“{STATUS[r.status]}”，不能再处理")
            if r.user_id == user["id"]:
                raise Problem(403, "不能处理自己提的申诉")
            v = {"handled_by": user["name"], "handled_at": now_iso(), "reply": body.reply}
            if body.action == "allow":
                config = dlp.current(c)
                rule = {x.id: x for x in [*active_rules(c), *(config.rules() if config else [])]}.get(r.rule_id)
                if not rule or rule.kind != "content":
                    raise Problem(409, "这次不是被内容规则拦的，不能临时放行。工具没有授权的，请选“转为策略调整”去加授权")
                event = c.execute(select(db.events.c.user_id).where(db.events.c.trace_id == r.trace_id, db.events.c.app_id == r.app_id, db.events.c.user_id != "")).scalar() or ""
                if not event and not body.whole_app:
                    raise Problem(409, "这次请求没有带员工身份，只能对整个应用放行。确认要这样做，请勾选“对整个应用放行”")
                who = "" if body.whole_app else event
                facts = [["申诉", f"{r.user_name}：{r.note}"], ["规则", rule.name], ["对谁", f"{r.app_id} 里的 {who}" if who else f"{r.app_id} 的所有人"], ["时长", f"{body.hours} 小时，到期自动恢复"], ["期间", "这条规则只记录，不拦截；其他规则不变"]]
                v |= {"status": "waiting", "change_id": requests.submit(store, c, "exempt", rule.id, f"临时放行：{r.app_id}，{rule.name}", facts, {"appeal": aid, "rule_id": rule.id, "app_id": r.app_id, "user_id": who, "hours": body.hours}, user, body.reply, {r.user_id, event})}
            else:
                v["status"] = {"adjust": "adjust", "uphold": "upheld"}[body.action]
            c.execute(update(t).where(t.c.id == aid).values(**v))
            admin_event(store, c, user, f"appeal.{body.action}", aid, f"{STATUS[v['status']]}：{body.reply}", trace_id=r.trace_id)
            return {"status": v["status"], "rule_id": r.rule_id}

    @app.post("/api/exemptions/{xid}/end")
    def end(xid: str, user: dict = Depends(need("appeals"))):
        x = db.exemptions
        with store.write() as c:
            r = c.execute(select(x).where(x.c.id == xid, x.c.ended_at.is_(None))).first()
            if not r:
                raise Problem(404, "没有这条临时放行，或它已经结束")
            c.execute(update(x).where(x.c.id == xid).values(ended_at=now_iso(), ended_by=user["name"]))
            store.bump(c)
            admin_event(store, c, user, "exempt.end", r.rule_id, f"提前结束临时放行：{r.app_id}")
        return {"ok": True}
