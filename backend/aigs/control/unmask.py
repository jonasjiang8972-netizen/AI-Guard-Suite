"""查看未脱敏数据的双人授权：安全管理员发起、审计管理员确认，两人都通过才生效；带范围和有效期，到期自动失效。

和流程审批（走 IM）、操作确认（发起人本人）分开记，审计里是单独的类型。记录只增不删。
"""
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.engine import Connection

from ..common import now_iso
from . import access, db, notify
from .service import Problem

# 发起后多少天没人确认就作废
WAIT_DAYS = 3
VIEWERS = {access.SYSADMIN, access.SECADMIN, access.AUDITOR}


def event(store, c: Connection, action: str, g, detail: str, actor: dict, **kw):
    store.append_event(c, {
        "id": uuid.uuid4().hex, "ts": now_iso(), "event_type": "unmask", "component": "control", "action": action, "target": g.viewer_name, "detail": detail, "grant_id": g.id,
        "requested_by": g.requested_name, "confirmed_by": g.decided_name, "scope": {"apps": g.apps, "trace_id": g.trace_id}, "expires_at": g.expires_at,
        "user_id": actor["id"], "user_name": actor["name"], "decision": "allow", "effect": "passed", **kw})


def _get(c: Connection, gid: str):
    g = c.execute(select(db.unmask_grants).where(db.unmask_grants.c.id == gid)).first()
    if not g:
        raise Problem(404, "没有这条授权")
    return g


def _set(c: Connection, gid: str, **v):
    c.execute(update(db.unmask_grants).where(db.unmask_grants.c.id == gid).values(**v))
    return _get(c, gid)


def request(store, c: Connection, actor: dict, v: dict) -> str:
    if access.SECADMIN not in actor["roles"]:
        raise Problem(403, "未脱敏数据授权由安全管理员发起")
    for a in v["apps"]:
        if not db.get_doc(c, db.apps, a):
            raise Problem(422, f"没有应用 {a}")
    p = c.execute(select(db.people).where(db.people.c.id == v["viewer_id"])).first()
    if not p or not any(access.holds(c, p.id, r) for r in VIEWERS):
        raise Problem(422, "查看人要登录过控制台，并且是系统管理员、安全管理员或审计管理员")
    gid = uuid.uuid4().hex[:12]
    c.execute(insert(db.unmask_grants).values(
        id=gid, status="pending", viewer_id=p.id, viewer_name=p.name, apps=v["apps"], trace_id=v["trace_id"], hours=v["hours"], reason=v["reason"],
        requested_by=actor["id"], requested_name=actor["name"], created_at=now_iso(), views=0))
    g = _get(c, gid)
    event(store, c, "request", g, f"申请让 {g.viewer_name} 查看 {'、'.join(g.apps)} 的原文 {g.hours} 小时：{g.reason}", actor)
    notify.to_role(store, c, access.AUDITOR, "待确认：查看未脱敏数据", [["发起人", actor["name"]], ["查看人", g.viewer_name], ["范围", "、".join(g.apps)], ["时长", f"{g.hours} 小时"], ["理由", g.reason]], "settings/access/unmask")
    return gid


def decide(store, c: Connection, gid: str, approve: bool, actor: dict, comment: str):
    if access.AUDITOR not in actor["roles"]:
        raise Problem(403, "未脱敏数据授权由审计管理员确认")
    g = _get(c, gid)
    if g.status != "pending":
        raise Problem(409, "这条授权已经处理过")
    if actor["id"] in (g.requested_by, g.viewer_id):
        raise Problem(403, "发起人和查看人不能自己确认，请由另一位审计管理员处理")
    if not access.holds(c, g.requested_by, access.SECADMIN):
        raise Problem(409, "发起人已经不是安全管理员，请驳回后重新发起")
    until = (datetime.now(UTC) + timedelta(hours=g.hours)).isoformat() if approve else None
    g = _set(c, gid, status="active" if approve else "rejected", decided_by=actor["id"], decided_name=actor["name"], decided_at=now_iso(), comment=comment, expires_at=until)
    event(store, c, "confirm" if approve else "reject", g, f"{'确认' if approve else '驳回'}让 {g.viewer_name} 查看原文" + (f"，{g.hours} 小时后失效" if approve else "") + (f"：{comment}" if comment else ""), actor)


def revoke(store, c: Connection, gid: str, actor: dict, reason: str):
    g = _get(c, gid)
    if g.status not in ("pending", "active"):
        raise Problem(409, "这条授权已经结束")
    g = _set(c, gid, status="revoked", ended_at=now_iso())
    event(store, c, "revoke", g, f"提前收回：{reason}", actor)


def expire(store, c: Connection):
    t, who = db.unmask_grants, {"id": "system", "name": "系统"}
    for g in c.execute(select(t).where(t.c.status == "active", t.c.expires_at < now_iso())).all():
        event(store, c, "expire", _set(c, g.id, status="expired", ended_at=now_iso()), f"到期自动失效，期间查看 {g.views} 次", who)
    old = (datetime.now(UTC) - timedelta(days=WAIT_DAYS)).isoformat()
    for g in c.execute(select(t).where(t.c.status == "pending", t.c.created_at < old)).all():
        event(store, c, "expire", _set(c, g.id, status="expired", ended_at=now_iso()), f"{WAIT_DAYS} 天没有确认，自动作废", who)


def covering(c: Connection, user_id: str, app_id: str, trace_id: str):
    t = db.unmask_grants
    for g in c.execute(select(t).where(t.c.viewer_id == user_id, t.c.status == "active", t.c.expires_at > now_iso())).all():
        if app_id in g.apps and (not g.trace_id or g.trace_id == trace_id):
            return g
    return None


def pending(c: Connection) -> int:
    return c.execute(select(func.count()).select_from(db.unmask_grants).where(db.unmask_grants.c.status == "pending")).scalar() or 0


def purge(c: Connection):
    c.execute(delete(db.originals).where(db.originals.c.expires_at < now_iso()))
