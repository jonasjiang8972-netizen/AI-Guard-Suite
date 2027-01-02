"""要告诉人的事先写进待发队列，和业务改动在同一个事务里；真正发送由 approvals.Hub 在事务外做（FR-51）。

三条线分开：流程审批走这里；操作确认只找发起人本人，双人授权在敏感内容解锁流程里，都不走 IM 审批。
"""
import uuid
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import insert, select, update
from sqlalchemy.engine import Connection

from ..common import keyed_hash, now_iso
from ..mail import ADDRESS
from . import db

RULE_CHANGE, NOTICE = "rule_change", "notice"


def _unique(v: list[str]) -> list[str]:
    return list(dict.fromkeys(x.strip() for x in v if x.strip()))


class Level(BaseModel):
    title: str = Field(min_length=1, max_length=30)
    user_id: str = Field(min_length=1, max_length=128)


class Route(BaseModel):
    """一种流程审批怎么走。levels 按顺序：先推给第一个人，超时推给下一个，都没处理按驳回算。"""
    enabled: bool = True
    channel: str = Field(min_length=1, max_length=32)
    levels: list[Level] = Field(min_length=1, max_length=5)
    timeout_minutes: int = Field(60, ge=5, le=10080)
    cc: list[str] = Field([], max_length=20)
    # 增强校验：收到结果时再核对审批人在身份系统同步来的目录里，而且在职
    directory_check: bool = False

    @field_validator("cc")
    @classmethod
    def _cc(cls, v):
        return check_emails(v)


class NoticeRoute(BaseModel):
    """提醒负责人的事发给谁。负责人在员工目录里有邮箱就发给本人，没有就发给这里的默认收件人。"""
    enabled: bool = True
    channel: str = Field("", max_length=32)
    users: list[str] = Field([], max_length=20)
    emails: list[str] = Field([], max_length=20)

    @field_validator("emails")
    @classmethod
    def _emails(cls, v):
        return check_emails(v)


def check_emails(v: list[str]) -> list[str]:
    import re
    v = _unique(v)
    if bad := [x for x in v if not re.match(ADDRESS, x)]:
        raise ValueError(f"邮箱地址不正确：{'、'.join(bad)[:100]}")
    return v


def later(minutes: float = 0, seconds: float = 0) -> str:
    return (datetime.now(UTC) + timedelta(minutes=minutes, seconds=seconds)).isoformat()


def event(store, c: Connection, action: str, target: str, detail: str, actor: dict | None = None, **kw):
    """流程审批的每一步都进审计链。"""
    actor = actor or {"id": "system", "name": "系统"}
    store.append_event(c, {"id": uuid.uuid4().hex, "ts": now_iso(), "event_type": "approval", "component": "control", "action": action, "target": target, "detail": detail,
                           "user_id": actor["id"], "user_name": actor["name"], "decision": "allow", "effect": "passed", **kw})


def link(store, path: str) -> str:
    return f"{store.settings.console_url}/#/{path}" if store.settings.console_url else ""


def queue(c: Connection, kind: str, channel: str, to: list[str], title: str, facts: list, path: str, **kw) -> str:
    did = uuid.uuid4().hex
    c.execute(insert(db.deliveries).values(id=did, kind=kind, channel=channel, to=to, payload={"title": title, "facts": facts, "path": path}, status="queued", attempts=0,
                                           next_at=now_iso(), created_at=now_iso(), **kw))
    return did


def token(store, did: str) -> str:
    """卡片里的令牌由推送编号算出来，库里不用存。只对这一次推送有效。"""
    return f"{did}_{keyed_hash(store.hash_key, 'im-card:' + did)[:32]}"


# ---------- 人 ----------

def person(c: Connection, user_id: str):
    """在员工目录里找这个人。没有接身份系统同步时找不到。"""
    from .nhi import _ids
    low = user_id.strip().lower()
    rows = [u for u in c.execute(select(db.users)).all() if low and (low in _ids(u) or (u.display_name or "").lower() == low)]
    return next((u for u in rows if u.active), rows[0] if rows else None)


def email_of(u) -> str:
    return next((e for e in (u.emails or []) if e), "") if u and u.active else ""


def binding(c: Connection, channel: str, user_id: str):
    t = db.bindings
    return c.execute(select(t).where(t.c.channel == channel, t.c.user_id == user_id)).first()


# ---------- 流程审批 ----------

def start(store, c: Connection, change_id: str, target: str, facts: list, banned: set[str], label: str = "规则变更"):
    """提交审批时调用。没有配置 IM 审批就什么都不做，仍在控制台审批。"""
    from .access import modules
    doc = db.get_doc(c, db.notify_routes, RULE_CHANGE)
    if not doc or not doc["enabled"] or not modules(c)["im"]:
        return
    c.execute(insert(db.approvals).values(id=change_id, route={**doc, "facts": facts, "target": target, "banned": sorted(banned), "label": label}, level=-1))
    if doc["cc"] and store.settings.smtp_host:
        queue(c, "mail", "", doc["cc"], f"待审批：{label}", facts, "rules/changes", approval_id=change_id, level="抄送")
    advance(store, c, change_id)


def advance(store, c: Connection, change_id: str) -> bool:
    """推给下一个能审批的人。没有下一个人时返回 False。"""
    from .access import lost
    t = db.approvals
    row = c.execute(select(t).where(t.c.id == change_id)).first()
    route, first = row.route, row.level == -1
    for i, lv in enumerate(route["levels"][row.level + 1:], row.level + 1):
        b = binding(c, route["channel"], lv["user_id"])
        u = person(c, lv["user_id"])
        why = "是这次变更的提交人或修改人" if lv["user_id"] in route["banned"] else "没有绑定这个 IM 账号，或绑定已解除" if not b or not b.approver else "已经没有流程审批人角色" if lost(c, lv["user_id"], "approver") else "账号已在身份系统中禁用" if u and not u.active else ""
        if why:
            event(store, c, "skip", route["target"], f"跳过{lv['title']} {b.user_name if b else lv['user_id']}：{why}", change_id=change_id)
            continue
        c.execute(update(t).where(t.c.id == change_id).values(level=i, user_id=b.user_id, user_name=b.user_name, deadline=later(route["timeout_minutes"])))
        queue(c, "card", route["channel"], [b.im_user], f"待审批：{route.get('label', '规则变更')}", route["facts"], "rules/changes", approval_id=change_id, user_id=b.user_id, user_name=b.user_name, level=lv["title"])
        if not first:
            event(store, c, "escalate", route["target"], f"超时没有处理，升级给{lv['title']} {b.user_name}", change_id=change_id)
        return True
    if first:
        # 一个能审批的人都没有：退回控制台，同样有时限
        c.execute(update(t).where(t.c.id == change_id).values(level=len(route["levels"]), deadline=later(route["timeout_minutes"]), degraded="没有可以推送的审批人"))
        event(store, c, "degrade", route["target"], "没有可以推送的审批人，改为控制台待办", change_id=change_id)
        return True
    return False


# ---------- 通知负责人 ----------

def to_role(store, c: Connection, role: str, title: str, facts: list, path: str):
    """发给有某个角色的人：绑定过 IM 的发 IM，员工目录里有邮箱的发邮件。一个都找不到时发给默认收件邮箱。"""
    from . import access
    doc = db.get_doc(c, db.notify_routes, NOTICE)
    if not doc or not doc["enabled"] or not access.modules(c)["im"]:
        return
    ids = [p for p in c.execute(select(db.people.c.id)).scalars() if access.holds(c, p, role)]
    sent = False
    for uid in ids:
        if doc["channel"] and (b := binding(c, doc["channel"], uid)):
            queue(c, "notice", doc["channel"], [b.im_user], title, facts, path, user_id=uid, user_name=b.user_name)
            sent = True
        if store.settings.smtp_host and (e := email_of(person(c, uid))):
            queue(c, "mail", "", [e], title, facts, path)
            sent = True
    if not sent and store.settings.smtp_host and doc["emails"]:
        queue(c, "mail", "", doc["emails"], title, facts, path)


def owner_notice(store, c: Connection, title: str, target: str, detail: str, owner: str, not_via: str = ""):
    """not_via：通道自己坏了的消息，不再往这个通道发。"""
    from .access import modules
    doc = db.get_doc(c, db.notify_routes, NOTICE)
    if not doc or not doc["enabled"] or not modules(c)["im"]:
        return
    u = person(c, owner) if owner else None
    facts = [["对象", target], ["说明", detail]]
    if store.settings.smtp_host and (to := [e] if (e := email_of(u)) else doc["emails"]):
        queue(c, "mail", "", to, title, facts, "alerts")
    if doc["channel"] and doc["channel"] != not_via:
        from .nhi import _ids
        ids = {x.lower() for x in doc["users"]}
        mine = _ids(u) if u and u.active else set()
        rows = c.execute(select(db.bindings).where(db.bindings.c.channel == doc["channel"])).all()
        for b in [r for r in rows if r.user_id.lower() in mine] or [r for r in rows if r.user_id.lower() in ids]:
            queue(c, "notice", doc["channel"], [b.im_user], title, facts, "alerts", user_id=b.user_id, user_name=b.user_name)
