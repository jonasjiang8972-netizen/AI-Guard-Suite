"""服务商运维人员的临时访问（FR-40，架构 §17）。

服务商的账号登录后没有任何权限。每次按次申请，走客户的流程审批，最长 8 小时，到期自动收回；可以续期两次，每次先由安全管理员批准，再走一次流程审批。
登录、看了什么、改了什么都进审计，客户随时能提前收回。查看原文、分配权限、审批这几样，申请也没有。
"""
import json
import time
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import Depends
from pydantic import BaseModel, Field
from sqlalchemy import insert, select, update
from sqlalchemy.engine import Connection

from ..common import now_iso
from . import access, db, notify, requests
from .service import Problem, admin_event

MAX_HOURS, RENEWALS, WARN_MINUTES = 8, 2, 30
# 服务商能申请的：看，以及少数几样实施时要改的
CAN_VIEW = ("overview", "assets", "servers", "domains", "alerts", "appeals", "rules", "dlp", "rollout", "identity", "channels", "audit", "effect", "analysis")
CAN_EDIT = ("assets", "servers", "domains", "channels")
STATUS = {"pending": "等审批", "active": "使用中", "rejected": "没有批准", "ended": "已提前收回", "expired": "已到期"}


class AskIn(BaseModel):
    fns: dict[str, str] = Field(min_length=1, max_length=len(CAN_VIEW))
    hours: int = Field(4, ge=1, le=MAX_HOURS)
    ticket: str = Field("", max_length=80)
    reason: str = Field(min_length=5, max_length=500)


class RenewIn(BaseModel):
    hours: int = Field(ge=1, le=MAX_HOURS)
    reason: str = Field(min_length=2, max_length=500)


class Decision(BaseModel):
    approve: bool


def _later(hours: float, start: str = "") -> str:
    return ((datetime.fromisoformat(start) if start else datetime.now(UTC)) + timedelta(hours=hours)).isoformat()


def active(c: Connection, user_id: str):
    t = db.vendor_grants
    return c.execute(select(t).where(t.c.user_id == user_id, t.c.status == "active", t.c.expires_at > now_iso()).order_by(t.c.expires_at.desc())).first()


def strong(claims: dict, rule: str) -> bool:
    """用没用多因素认证登录。rule 形如 amr=mfa|hwk 或 acr=gold，几条用逗号隔开，满足一条就行。"""
    for part in rule.split(","):
        name, _, values = part.strip().partition("=")
        got = claims.get(name)
        if set([got] if isinstance(got, str) else [str(x) for x in got or []]) & {v.strip() for v in values.split("|")}:
            return True
    return False


def _event(store, c: Connection, user: dict, action: str, target: str, detail: str, **kw):
    store.append_event(c, {"id": uuid.uuid4().hex, "ts": now_iso(), "event_type": "vendor", "component": "control", "action": action, "target": target, "detail": detail, "user_id": user["id"], "user_name": user["name"],
                           "decision": "allow", "effect": "passed", **kw})


class Trail:
    """服务商每打开一个页面、每做一次操作都记一条。页面定时刷新的同一个接口，5 分钟内只记一次。"""

    def __init__(self, store):
        self.store, self.last = store, {}

    def note(self, user: dict, method: str, path: str, grant: str, polled: bool):
        key = (user["id"], method, path)
        now = time.monotonic()
        if method == "GET" and now - self.last.get(key, -1e9) < 300 or polled and key in self.last:
            return
        if len(self.last) > 5000:
            self.last.clear()
        self.last[key] = now
        with self.store.write() as c:
            _event(self.store, c, user, "view" if method == "GET" else "change", path[:200], f"{'查看' if method == 'GET' else '操作'} {method} {path[:200]}", grant_id=grant)


def _approved(store, c: Connection, ch, actor: dict):
    t = db.vendor_grants
    g = c.execute(select(t).where(t.c.id == ch.payload["grant"])).first()
    c.execute(update(t).where(t.c.id == g.id).values(status="active", starts_at=now_iso(), expires_at=_later(g.hours)))


def _refused(store, c: Connection, ch, actor: dict, why: str):
    c.execute(update(db.vendor_grants).where(db.vendor_grants.c.id == ch.payload["grant"]).values(status="rejected", ended_at=now_iso()))


requests.HANDLERS["vendor"] = requests.Handler("服务商临时访问", _approved, _refused)


def _renewed(store, c: Connection, ch, actor: dict):
    t = db.vendor_grants
    g = c.execute(select(t).where(t.c.id == ch.payload["grant"])).first()
    if g.status != "active" or g.expires_at <= now_iso():
        raise Problem(409, "原来的授权已经结束，不能再续期，请服务商重新申请")
    c.execute(update(t).where(t.c.id == g.id).values(expires_at=_later(ch.payload["hours"], g.expires_at), renewals=g.renewals + 1, renewal=None))
    _event(store, c, {"id": g.user_id, "name": g.user_name}, "renewal", g.id, f"{actor['name']} 批准续期 {ch.payload['hours']} 小时")


def _not_renewed(store, c: Connection, ch, actor: dict, why: str):
    c.execute(update(db.vendor_grants).where(db.vendor_grants.c.id == ch.payload["grant"]).values(renewal=None))


requests.HANDLERS["renew"] = requests.Handler("服务商续期", _renewed, _not_renewed)


def expire(store, c: Connection):
    t = db.vendor_grants
    for g in c.execute(select(t).where(t.c.status == "active", t.c.expires_at <= now_iso())).all():
        c.execute(update(t).where(t.c.id == g.id).values(status="expired", ended_at=now_iso(), renewal=None))
        _event(store, c, {"id": g.user_id, "name": g.user_name}, "expire", g.id, "临时授权到期，已自动收回")


def register(app, store, settings, need, person):
    t = db.vendor_grants

    def show(g) -> dict:
        left = (datetime.fromisoformat(g.expires_at) - datetime.now(UTC)).total_seconds() / 60 if g.status == "active" else None
        return {**dict(g._mapping), "status_text": STATUS[g.status], "fn_text": [f"{access.FUNCTIONS[k].label}（{'可改' if v == 'edit' else '只看'}）" for k, v in g.fns.items() if k in access.FUNCTIONS],
                "left_minutes": round(left) if left is not None else None, "can_renew": g.status == "active" and g.renewals < RENEWALS and not g.renewal, "renewals_left": RENEWALS - g.renewals, "warn": left is not None and left <= WARN_MINUTES}

    async def staff(user: dict = Depends(person)) -> dict:
        if not user.get("vendor"):
            raise Problem(403, "这是服务商人员用的页面")
        return user

    @app.get("/api/vendor/mine")
    def mine(user: dict = Depends(staff)):
        with store.read() as c:
            return {"items": [show(g) for g in c.execute(select(t).where(t.c.user_id == user["id"]).order_by(t.c.created_at.desc()).limit(30))], "max_hours": MAX_HOURS, "renewals": RENEWALS,
                    "fns": [{"id": k, "label": access.FUNCTIONS[k].label, "edit": k in CAN_EDIT} for k in CAN_VIEW]}

    @app.post("/api/vendor/requests")
    def ask(body: AskIn, user: dict = Depends(staff)):
        if bad := [k for k, v in body.fns.items() if k not in CAN_VIEW or v not in ("view", "edit") or v == "edit" and k not in CAN_EDIT]:
            raise Problem(422, f"这几项不能申请：{'、'.join(access.FUNCTIONS[k].label if k in access.FUNCTIONS else k for k in bad)}")
        with store.write() as c:
            if c.execute(select(t.c.id).where(t.c.user_id == user["id"], t.c.status.in_(["pending", "active"]))).first():
                raise Problem(409, "你已经有一份在等审批或正在使用的授权")
            gid = uuid.uuid4().hex[:12]
            what = "、".join(f"{access.FUNCTIONS[k].label}（{'可改' if v == 'edit' else '只看'}）" for k, v in body.fns.items())
            cid = requests.submit(store, c, "vendor", gid, f"服务商临时访问：{user['name']}", [["服务商人员", user["name"]], ["能做什么", what], ["时长", f"{body.hours} 小时，从批准时算起"], ["工单号", body.ticket or "没有填"], ["看不到", "未脱敏的原文"]],
                                  {"grant": gid}, user, body.reason)
            c.execute(insert(t).values(id=gid, status="pending", user_id=user["id"], user_name=user["name"], fns=body.fns, hours=body.hours, reason=body.reason, ticket=body.ticket, created_at=now_iso(), renewals=0, change_id=cid))
            _event(store, c, user, "request", gid, f"申请临时访问 {body.hours} 小时：{what}。{body.reason}")
        return {"id": gid}

    @app.post("/api/vendor/grants/{gid}/renew")
    def renew(gid: str, body: RenewIn, user: dict = Depends(staff)):
        with store.write() as c:
            g = c.execute(select(t).where(t.c.id == gid, t.c.user_id == user["id"])).first()
            if not g or g.status != "active" or g.expires_at <= now_iso():
                raise Problem(409, "只有正在使用的授权能续期，到期后请重新申请")
            if g.renewals >= RENEWALS:
                raise Problem(409, f"已经续期 {RENEWALS} 次，请重新申请，走一次流程审批")
            if g.renewal:
                raise Problem(409, "上一次续期还在等客户批准")
            c.execute(update(t).where(t.c.id == gid).values(renewal={"hours": body.hours, "reason": body.reason, "at": now_iso(), "step": "secadmin"}))
            _event(store, c, user, "renew", gid, f"申请续期 {body.hours} 小时：{body.reason}")
            notify.to_role(store, c, "secadmin", "服务商申请续期，等你批准", [["服务商人员", user["name"]], ["续多久", f"{body.hours} 小时"], ["理由", body.reason]], "settings/vendor")
        return {"ok": True}

    @app.post("/api/vendor/grants/{gid}/finish")
    def finish(gid: str, user: dict = Depends(staff)):
        _stop(gid, user, "用完了，主动交回", mine=True)
        return {"ok": True}

    def _stop(gid: str, user: dict, why: str, mine: bool = False):
        with store.write() as c:
            g = c.execute(select(t).where(t.c.id == gid, t.c.status == "active", *([t.c.user_id == user["id"]] if mine else []))).first()
            if not g:
                raise Problem(404, "没有这份授权，或它已经结束")
            c.execute(update(t).where(t.c.id == gid).values(status="ended", ended_at=now_iso(), ended_by=user["name"], renewal=None))
            _event(store, c, {"id": g.user_id, "name": g.user_name}, "end", gid, f"{user['name']} 收回：{why}")

    # ---------- 客户这边 ----------

    @app.get("/api/vendor/grants")
    def listing(user: dict = Depends(need("vendor", "view"))):
        e = db.events
        with store.read() as c:
            trail = [json.loads(p) for p in c.execute(select(e.c.payload).where(e.c.event_type == "vendor").order_by(e.c.seq.desc()).limit(200)).scalars()]
            return {"items": [show(g) for g in c.execute(select(t).order_by(t.c.created_at.desc()).limit(200))], "trail": [{k: x.get(k) for k in ("id", "ts", "user_name", "action", "detail", "grant_id", "target")} for x in trail]}

    @app.post("/api/vendor/grants/{gid}/renewal")
    def decide(gid: str, body: Decision, user: dict = Depends(need("renewal"))):
        with store.write() as c:
            g = c.execute(select(t).where(t.c.id == gid, t.c.status == "active")).first()
            if not g or not g.renewal or g.renewal["step"] != "secadmin":
                raise Problem(404, "没有等你处理的续期")
            who, hours = {"id": g.user_id, "name": g.user_name, "roles": [access.VENDOR]}, g.renewal["hours"]
            new = None
            if body.approve:
                cid = requests.submit(store, c, "renew", gid, f"服务商续期：{g.user_name}", [["服务商人员", g.user_name], ["再用多久", f"{hours} 小时，接在原来的到期时间后面"], ["第几次", f"{g.renewals + 1}，最多 {RENEWALS} 次"], ["安全管理员", f"{user['name']} 已批准"]],
                                      {"grant": gid, "hours": hours}, who, g.renewal["reason"], {user["id"]})
                new = {**g.renewal, "step": "approval", "by": user["name"], "change_id": cid}
            c.execute(update(t).where(t.c.id == gid).values(renewal=new))
            _event(store, c, who, "renewal", gid, f"安全管理员 {user['name']} {'批准' if body.approve else '没有批准'}续期 {hours} 小时" + ("，转流程审批" if body.approve else ""))
            admin_event(store, c, user, "vendor.renewal", gid, f"{'批准' if body.approve else '拒绝'}服务商 {g.user_name} 续期 {hours} 小时")
        return {"ok": True}

    @app.post("/api/vendor/grants/{gid}/end")
    def end(gid: str, user: dict = Depends(need("vendor"))):
        _stop(gid, user, "客户提前收回")
        return {"ok": True}
