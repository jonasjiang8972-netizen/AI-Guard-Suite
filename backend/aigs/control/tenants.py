"""租户登记和集团汇总。登记在主租户里，创建要两个人确认（见 access.py）。"""
import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from ..tenancy import MAIN, Dispatcher, Tenant
from . import access, db
from .service import SYSTEM, Problem, admin_event, bootstrap


def ids(store) -> list[str]:
    with store.read() as c:
        return [d["id"] for d in db.all_docs(c, db.tenants)]


def info(c: Connection) -> dict:
    """这个租户自己的信息，登记时写进它自己的库里，下发给网关。"""
    return db.get_doc(c, db.settings, "tenant") or {"id": MAIN, "name": "集团"}


class Registry(Dispatcher):
    """控制面的全部租户。"""

    def __init__(self, settings, make):
        self.settings, self._make = settings, make
        super().__init__(make(settings, self))
        self.store = self.apps[MAIN].state.store

    async def listed(self) -> list[Tenant]:
        with self.store.read() as c:
            return [Tenant(**d) for d in db.all_docs(c, db.tenants)]

    def make(self, t: Tenant):
        return self._make(self.settings.for_tenant(t.id), self)

    def check(self, c: Connection, v: dict) -> Tenant:
        t = Tenant(**{k: v[k] for k in ("id", "name", "issuers") if k in v})
        if t.id == MAIN:
            raise Problem(422, "main 是集团自己，不能用作编号")
        known = [x.strip() for x in self.settings.idp_issuers.split(",") if x.strip()]
        if bad := [x for x in t.issuers if x not in known]:
            raise Problem(422, f"签发方 {'、'.join(bad)} 还没有写进部署配置（AIGS_IDP_ISSUERS）")
        if t.issuers and known and known[0] in t.issuers:
            raise Problem(422, "集团自己的签发方不能划给子公司")
        for d in db.all_docs(c, db.tenants):
            if d["id"] != t.id and set(d.get("issuers") or []) & set(t.issuers):
                raise Problem(409, f"签发方已经划给租户 {d['id']}")
        if not db.get_doc(c, db.tenants, t.id):
            first = [v.get("superadmin") or "", v.get("auditor") or ""]
            if not all(first) or first[0] == first[1]:
                raise Problem(422, "新租户要指定第一位受限超级管理员和第一位审计管理员，而且不能是同一个人")
        return t

    def save(self, c: Connection, v: dict, actor: dict, reason: str):
        """在主租户的事务里登记；它自己的库随后由 open 准备。"""
        t = self.check(c, v)
        old = db.get_doc(c, db.tenants, t.id) or {}
        keep = old.get("first") or {"superadmin": v.get("superadmin"), "auditor": v.get("auditor")}
        db.put_doc(c, db.tenants, t.id, {**t.model_dump(exclude={"foreign"}), "status": old.get("status", "active"), "first": keep, "created_at": old.get("created_at") or datetime.now(UTC).isoformat()})
        mine = info(c)
        db.put_doc(c, db.settings, "tenant", {**mine, "foreign": sorted({i for d in db.all_docs(c, db.tenants) for i in d.get("issuers") or []})})
        self.store.bump(c)
        admin_event(self.store, c, actor, "tenant.save", t.id, f"{'修改' if old else '新建'}租户 {t.name}：{reason}")

    def prepare(self, store, tenant: str):
        """租户自己的库第一次打开时：写入租户信息和最初的两位管理员。之后集团改了签发方，也在这里同步过去。"""
        with self.store.read() as c:
            d = db.get_doc(c, db.tenants, tenant)
        want = {k: d.get(k) for k in ("id", "name", "issuers")}
        with store.write() as c:
            if info(c) == want:
                return
            fresh = not db.get_doc(c, db.settings, "tenant")
            db.put_doc(c, db.settings, "tenant", want)
            store.bump(c)
            if fresh:
                for role, uid in d["first"].items():
                    access.assign(store, c, SYSTEM, {"user_id": uid, "role": role, "domains": None, "expires_at": None, "reason": "集团新建租户时指定"})

    async def refresh(self):
        await super().refresh()
        for d in await self.listed():
            app = self.apps.get(d.id)
            if app:
                self.prepare(app.state.store, d.id)

    async def mine(self, authorization: str) -> list[dict]:
        """这个人能进哪些租户。"""
        out = []
        for tid, app in self.apps.items():
            try:
                await app.state.person(authorization)
            except Exception:
                continue
            with app.state.store.read() as c:
                out.append({"id": tid, "name": info(c)["name"]})
        return out

    def group(self) -> list[dict]:
        """集团汇总：只有数字，没有明细。"""
        out = []
        with self.store.read() as c:
            listed = [{"id": MAIN, "name": info(c)["name"], "status": "active"}, *db.all_docs(c, db.tenants)]
        for d in listed:
            row = {"id": d["id"], "name": d["name"], "status": d["status"], "issuers": d.get("issuers") or [], "ready": d["id"] in self.apps}
            if row["ready"]:
                store = self.apps[d["id"]].state.store
                with store.read() as c:
                    row |= summary(store, c)
            out.append(row)
        return out


def summary(store, c: Connection) -> dict:
    d, a = db.event_daily, db.alerts
    since = (datetime.now(UTC) - timedelta(days=6)).isoformat()[:10]
    calls = {r[0]: int(r[1]) for r in c.execute(select(d.c.effect, func.sum(d.c.calls)).where(d.c.day >= since, d.c.checkpoint.in_(["C1", "C2"])).group_by(d.c.effect))}
    risk = {r[0]: r[1] for r in c.execute(select(a.c.risk, func.count()).where(a.c.status == "open").group_by(a.c.risk))}
    count = lambda t: c.execute(select(func.count()).select_from(t)).scalar() or 0  # noqa: E731
    last = store.last_verify(c)
    admin = c.execute(select(func.count()).select_from(db.events).where(db.events.c.event_type == "admin", db.events.c.ts >= since)).scalar() or 0
    return {"calls": sum(calls.values()), "blocked": calls.get("blocked", 0) + calls.get("fail_closed", 0), "open_alerts": sum(risk.values()), "high_alerts": risk.get("high", 0),
            "apps": count(db.apps), "agents": count(db.agents), "servers": count(db.servers), "admin_changes": admin,
            "pending_changes": c.execute(select(func.count()).select_from(db.changes).where(db.changes.c.status == "pending")).scalar() or 0,
            "chain": {k: last.get(k) for k in ("ok", "checked", "finished_at")} if last.get("finished_at") else None}


def set_status(registry: Registry, tenant: str, status: str, actor: dict, reason: str):
    store = registry.store
    with store.write() as c:
        d = db.get_doc(c, db.tenants, tenant)
        if not d:
            raise Problem(404, "没有这个租户")
        db.put_doc(c, db.tenants, tenant, {**d, "status": status})
        access.super_event(store, c, actor, "tenant.status", tenant, f"{'停用' if status == 'suspended' else '恢复'}租户 {d['name']}：{reason}")


def cached(path) -> list[Tenant]:
    try:
        return [Tenant(**x) for x in json.loads(path.read_text("utf-8"))]
    except (OSError, ValueError):
        return []


__all__ = ["MAIN", "Registry", "bootstrap", "ids", "info"]
