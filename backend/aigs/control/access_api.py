"""角色与授权的接口（前端 PRD P-11、P-12、P-14）：角色分配、权限分派、商用设置、资源域、脱敏项、双人授权和查看原文。"""
from datetime import datetime

from fastapi import Depends, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select, update

from ..common import now_iso
from ..originals import unseal
from ..tenancy import MAIN
from . import access, db, unmask
from .service import Problem, admin_event

DOMAIN_KINDS = {"idc": "IDC 机房", "cloud": "云账号或 VPC", "endpoint": "终端组", "other": "其他"}


class Reason(BaseModel):
    reason: str = Field(min_length=2, max_length=500)


class AssignIn(Reason):
    user_id: str = Field(min_length=1, max_length=128)
    user_name: str = Field("", max_length=128)
    role: str
    domains: list[str] | None = Field(None, max_length=100)  # 空表示全部范围
    expires_at: str = ""

    @field_validator("role")
    @classmethod
    def _role(cls, v):
        if v not in access.ROLES:
            raise ValueError("没有这个角色")
        return v

    @field_validator("expires_at")
    @classmethod
    def _until(cls, v):
        if not v:
            return ""
        t = datetime.fromisoformat(v.replace("Z", "+00:00"))
        if not t.tzinfo:
            raise ValueError("有效期要带时区")
        return t.astimezone(access.UTC).isoformat()


class Cell(BaseModel):
    roles: list[str] = []
    users: list[str] = Field([], max_length=50)


class PermIn(Reason):
    view: Cell | None = None
    edit: Cell | None = None


class Licence(BaseModel):
    customer: str = Field("", max_length=120)
    number: str = Field("", max_length=120)
    edition: str = Field("", max_length=60)
    versions: str = Field("", max_length=120)
    expires_on: str = Field("", pattern=r"^(\d{4}-\d{2}-\d{2})?$")


class CommercialIn(Reason):
    licence: Licence | None = None  # 不传就不改
    modules: dict[str, bool] = {}


class TenantIn(Reason):
    id: str
    name: str = Field(min_length=1, max_length=80)
    issuers: list[str] = Field([], max_length=5)
    superadmin: str = Field("", max_length=128)
    auditor: str = Field("", max_length=128)


class DomainIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    kind: str = Field("other", pattern="^(idc|cloud|endpoint|other)$")
    note: str = Field("", max_length=300)
    # 主负责人，以及离职时依次接手的 A 岗、B 岗
    owner: str = Field("", max_length=128)
    backups: list[str] = Field([], max_length=3)
    # 这个域里的系统和数据最高到哪一级，给风险打分用
    level: str = Field("", pattern="^(L[1-5]|)$")


class KeepIn(Reason):
    days: int = Field(ge=0, le=90)


class GrantIn(Reason):
    viewer_id: str = Field(min_length=1, max_length=128)
    apps: list[str] = Field(min_length=1, max_length=50)
    trace_id: str = Field("", pattern=r"^[0-9a-f]{0,64}$")
    hours: int = Field(ge=1, le=72)


class Decision(BaseModel):
    approve: bool
    comment: str = Field("", max_length=500)


def register(app, store, settings, need, person, within, credentials, registry):
    # ---------- 角色分配：受限超级管理员 ----------

    @app.get("/api/access")
    def overview(user: dict = Depends(need("access", "view"))):
        t = db.role_assignments
        with store.read() as c:
            people = []
            for p in c.execute(select(db.people).order_by(db.people.c.name)).all():
                now = access.roles_of(c, p.id, p.idp_roles or [])
                people.append({"id": p.id, "name": p.name, "idp_roles": p.idp_roles, "last_seen": p.last_seen, "roles": list(now), "clash": access.clash(set(access.roles_of(c, p.id, p.idp_roles or [], raw=True)))})
            return {
                "people": people, "roles": access.ROLES, "scopable": sorted(access.SCOPABLE), "domains": db.all_docs(c, db.domains),
                "assignments": [{**dict(r._mapping), "state": "revoked" if r.revoked_at else "expired" if r.expires_at and r.expires_at <= now_iso() else "active"}
                                for r in c.execute(select(t).order_by(t.c.created_at.desc()).limit(500))],
                "functions": [{"id": k, "label": f.label, "locked": f.locked, "scoped": f.scoped, "note": f.note, "module": f.module, "has_view": f.view is not None,
                               "has_edit": f.edit is not None and k != "commercial", "edit_choices": f.edit_choices,
                               "view_choices": (*access.VIEW_CHOICES, access.SUPER) if k == "commercial" else access.VIEW_CHOICES, "default": access._default(f), **access.table(c)[k]} for k, f in access.FUNCTIONS.items() if store.tenant == MAIN or not f.group]}

    @app.post("/api/access/assignments")
    def assign(body: AssignIn, user: dict = Depends(need("access"))):
        v = {**body.model_dump(), "expires_at": body.expires_at or None}
        with store.write() as c:
            return {"id": access.ask(store, c, user, "role", v, access.assign(store, c, user, v, dry=True), v["user_id"].strip(), body.reason), "pending": True}

    @app.get("/api/access/requests")
    def requests(user: dict = Depends(need("access", "view"))):
        t = db.access_requests
        with store.read() as c:
            return [{k: v for k, v in r._mapping.items() if k != "payload"} for r in c.execute(select(t).order_by(t.c.created_at.desc()).limit(200))]

    @app.post("/api/access/requests/{rid}/decision")
    def settle(rid: str, body: Decision, user: dict = Depends(need("access", "view"))):
        if not {access.SUPER, access.AUDITOR} & set(user["roles"]):
            raise Problem(403, "只有受限超级管理员和审计管理员能确认")

        def apply(row, asker, by):
            p = row.payload
            if row.kind == "role":
                return {"id": access.assign(store, c, asker, p, by=by)}
            if row.kind == "perms":
                access.save_perms(store, c, asker, p["fn"], p["cells"], row.reason, by=by)
            elif row.kind == "reset":
                access.reset_perms(store, c, asker, row.reason, by)
            elif row.kind == "tenant":
                registry.save(c, p, asker, f"{row.reason}。确认人：{by}")
        with store.write() as c:
            return access.settle(store, c, rid, body.approve, user, body.comment, apply)

    @app.post("/api/access/assignments/{aid}/revoke")
    def unassign(aid: str, body: Reason, user: dict = Depends(need("access"))):
        with store.write() as c:
            access.unassign(store, c, user, aid, body.reason)
        return {"ok": True}

    # ---------- 权限分派 ----------

    @app.put("/api/access/perms/{fn}")
    def put_perms(fn: str, body: PermIn, user: dict = Depends(need("access"))):
        cells = body.model_dump(exclude={"reason"}, exclude_none=True)
        with store.write() as c:
            return {"id": access.ask(store, c, user, "perms", {"fn": fn, "cells": cells}, access.save_perms(store, c, user, fn, cells, body.reason, dry=True), "", body.reason), "pending": True}

    @app.post("/api/access/perms/reset")
    def reset_perms(body: Reason, user: dict = Depends(need("access"))):
        with store.write() as c:
            return {"id": access.ask(store, c, user, "reset", {}, "把权限分派全部恢复成出厂配置", "", body.reason), "pending": True}

    # ---------- 集团：租户 ----------

    @app.get("/api/group")
    def group(user: dict = Depends(need("group", "view"))):
        return {"tenants": registry.group(), "issuers": [x.strip() for x in settings.idp_issuers.split(",") if x.strip()][1:]}

    @app.post("/api/group/tenants")
    def add_tenant(body: TenantIn, user: dict = Depends(need("group"))):
        v = body.model_dump()
        with store.write() as c:
            t = registry.check(c, v)
            old = db.get_doc(c, db.tenants, t.id)
            return {"id": access.ask(store, c, user, "tenant", v, f"{'修改' if old else '新建'}租户 {t.name}（{t.id}）", "", body.reason), "pending": True}

    @app.post("/api/group/tenants/{tid}/{action}")
    def tenant_action(tid: str, action: str, body: Reason, user: dict = Depends(need("group"))):
        if action not in ("suspend", "resume"):
            raise Problem(404, "没有这个操作")
        from .tenants import set_status
        set_status(registry, tid, "suspended" if action == "suspend" else "active", user, body.reason)
        return {"ok": True}

    @app.get("/api/tenants/mine")
    def my_tenants(request: Request, user: dict = Depends(person)):
        """页面顶部的租户切换：这个人能进哪些租户。"""
        return {"now": store.tenant, "items": registry.mine(request.state.claims)}

    # ---------- 商用设置 ----------

    @app.get("/api/commercial")
    def commercial(user: dict = Depends(need("commercial", "view"))):
        boss = user["access"].scope("commercial", "edit") is None
        with store.read() as c:
            on = access.modules(c)
            # 没开通的模块只有能开关的人看得到
            return {"licence": Licence(**access.doc(c, "commercial").get("licence") or {}).model_dump(), "can_edit": boss,
                    "modules": [{"id": k, "name": n, "note": note, "on": on[k]} for k, (n, note) in access.MODULES.items() if boss or on[k]]}

    @app.put("/api/commercial")
    def put_commercial(body: CommercialIn, user: dict = Depends(need("commercial"))):
        with store.write() as c:
            access.save_commercial(store, c, user, body.licence.model_dump() if body.licence else None, body.modules, body.reason)
        return {"ok": True}

    @app.post("/api/audit/seen")
    def seen(user: dict = Depends(need("adminlog", "view"))):
        with store.write() as c:
            access.mark_super_changes(store, c, user["id"])
        return {"ok": True}

    # ---------- 资源域：系统管理员 ----------

    @app.get("/api/domains")
    def domains(user: dict = Depends(need("domains", "view"))):
        with store.read() as c:
            n: dict[str, dict] = {}
            for kind, t in (("apps", db.apps), ("agents", db.agents), ("servers", db.servers)):
                for a in db.all_docs(c, t):
                    n.setdefault(a.get("domain_id") or "", {"apps": 0, "agents": 0, "servers": 0})[kind] += 1
            zero = {"apps": 0, "agents": 0, "servers": 0}
            return {"items": [{**d, "count": n.get(d["id"], zero)} for d in db.all_docs(c, db.domains)], "unassigned": {**n.get("", zero), "agents": 0}}

    @app.put("/api/domains/{did}")
    def put_domain(did: str, body: DomainIn, user: dict = Depends(need("domains"))):
        import re
        if not re.fullmatch(r"[a-z0-9][a-z0-9_\-]{0,31}", did):
            raise Problem(422, "编号用小写字母、数字、横线和下划线")
        with store.write() as c:
            old = db.get_doc(c, db.domains, did)
            db.put_doc(c, db.domains, did, {"id": did, "source": "手工", **body.model_dump()})
            admin_event(store, c, user, "domain.save", did, f"{'修改' if old else '新建'}资源域 {body.name}（{DOMAIN_KINDS[body.kind]}）")
        return {"ok": True}

    @app.delete("/api/domains/{did}")
    def del_domain(did: str, user: dict = Depends(need("domains"))):
        with store.write() as c:
            if not db.get_doc(c, db.domains, did):
                raise Problem(404, "没有这个资源域")
            if any(a.get("domain_id") == did for t in (db.apps, db.agents, db.servers) for a in db.all_docs(c, t)):
                raise Problem(409, "还有资产属于这个资源域，请先改到别处")
            if any(did in (r.domains or []) for r in c.execute(select(db.role_assignments).where(db.role_assignments.c.revoked_at.is_(None)))):
                raise Problem(409, "还有人的角色限定在这个资源域，请先收回")
            c.execute(db.domains.delete().where(db.domains.c.id == did))
            admin_event(store, c, user, "domain.delete", did)
        return {"ok": True}

    # ---------- 脱敏项：哪些应用保存原文 ----------

    @app.get("/api/masking")
    def masking(user: dict = Depends(need("masking", "view"))):
        o = db.originals
        with store.read() as c:
            n = {a: k for a, k in c.execute(select(o.c.app_id, access.func.count()).group_by(o.c.app_id)).all()}
            return {"ready": bool(settings.original_key_ref), "apps": [{"id": a["id"], "name": a["name"], "days": a.get("keep_original_days") or 0, "stored": n.get(a["id"], 0)} for a in db.all_docs(c, db.apps)]}

    @app.put("/api/masking/{app_id}")
    async def put_masking(app_id: str, body: KeepIn, user: dict = Depends(need("masking"))):
        if body.days:
            if not settings.original_key_ref:
                raise Problem(422, "还没有配置加密密钥（AIGS_ORIGINAL_KEY_REF），不能保存原文")
            try:
                await credentials.get(settings.original_key_ref)
            except ValueError as e:
                raise Problem(422, f"取不到加密密钥：{e}") from e
        with store.write() as c:
            a = db.get_doc(c, db.apps, app_id)
            if not a:
                raise Problem(404, "没有这个应用")
            old = a.get("keep_original_days") or 0
            db.put_doc(c, db.apps, app_id, {**a, "keep_original_days": body.days})
            store.bump(c)
            admin_event(store, c, user, "masking.save", app_id, f"保存原文：{f'{old} 天' if old else '不存'} → {f'{body.days} 天' if body.days else '不存'}。{body.reason}")
        return {"ok": True}

    # ---------- 双人授权 ----------

    @app.get("/api/unmask")
    def grants(user: dict = Depends(need("unmask", "view"))):
        t = db.unmask_grants
        with store.read() as c:
            can = [{"id": p.id, "name": p.name} for p in c.execute(select(db.people).order_by(db.people.c.name)).all() if any(access.holds(c, p.id, r) for r in unmask.VIEWERS)]
            return {"items": [dict(r._mapping) for r in c.execute(select(t).order_by(t.c.created_at.desc()).limit(300))], "viewers": can,
                    "apps": [{"id": a["id"], "name": a["name"], "days": a.get("keep_original_days") or 0} for a in db.all_docs(c, db.apps)]}

    @app.post("/api/unmask")
    def ask(body: GrantIn, user: dict = Depends(need("unmask"))):
        with store.write() as c:
            return {"id": unmask.request(store, c, user, body.model_dump())}

    @app.post("/api/unmask/{gid}/decision")
    def decide(gid: str, body: Decision, user: dict = Depends(need("unmask"))):
        with store.write() as c:
            unmask.decide(store, c, gid, body.approve, user, body.comment)
        return {"ok": True}

    @app.post("/api/unmask/{gid}/revoke")
    def revoke(gid: str, body: Reason, user: dict = Depends(need("unmask"))):
        with store.write() as c:
            unmask.revoke(store, c, gid, user, body.reason)
        return {"ok": True}

    @app.get("/api/unmask/mine")
    def mine(user: dict = Depends(need("audit", "view", True))):
        """我现在能看哪些应用的原文，审计页面用来决定显不显示按钮。"""
        t = db.unmask_grants
        with store.read() as c:
            return [{"id": g.id, "apps": g.apps, "trace_id": g.trace_id, "expires_at": g.expires_at} for g in c.execute(
                select(t).where(t.c.viewer_id == user["id"], t.c.status == "active", t.c.expires_at > now_iso()))]

    @app.post("/api/events/{eid}/original")
    async def original(eid: str, body: Reason, response: Response, user: dict = Depends(need("audit", "view", True))):
        """看一条原文。先记审计再给内容，记不上就不给。"""
        response.headers["cache-control"] = "no-store"
        with store.read() as c:
            box = c.execute(select(db.originals).where(db.originals.c.event_id == eid, db.originals.c.expires_at > now_iso())).first()
            if not box or not within(c, user).has("apps", box.app_id):
                raise Problem(404, "这条记录没有保存原文，或已经到期删除")
            if not unmask.VIEWERS & set(user["roles"]) or not unmask.covering(c, user["id"], box.app_id, box.trace_id):
                raise Problem(403, "看原文要先取得双人授权：安全管理员发起、审计管理员确认")
        try:
            text = unseal(await credentials.get(settings.original_key_ref), box, f"{eid}|{box.app_id}")
        except ValueError as e:
            raise Problem(409, str(e)) from e
        with store.write() as c:
            g = unmask.covering(c, user["id"], box.app_id, box.trace_id)  # 取密钥期间可能被收回
            if not g:
                raise Problem(403, "授权刚刚失效")
            c.execute(update(db.unmask_grants).where(db.unmask_grants.c.id == g.id).values(views=g.views + 1))
            unmask.event(store, c, "view", g, f"查看 {box.app_id} 的一条原文：{body.reason}", user, app_id=box.app_id, viewed_event=eid, viewed_trace=box.trace_id)
        return {"text": text, "cut": box.cut, "expires_at": box.expires_at}
