"""资产归属（FR-39，前端 P-13）：每个应用、Agent、MCP 服务、凭据和资源域都要有有效的负责人，前三种还要属于某个资源域。

负责人离职或被禁用时，按资源域登记的顺序（主负责人、A 岗、B 岗）自动移交给下一个还在职的人；没有人接就进待认领清单，每周提醒系统管理员。
"""
import json

from fastapi import Depends
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.engine import Connection

from ..common import now_iso
from . import access, db, nhi, notify
from .service import SYSTEM, Problem, admin_event

TABLES = {"app": ("应用", db.apps, "apps"), "agent": ("Agent", db.agents, "agents"), "server": ("MCP 服务", db.servers, "servers"), "domain": ("资源域", db.domains, "")}
REMIND_DAYS = 7


class ClaimIn(BaseModel):
    items: list[dict] = Field(min_length=1, max_length=200)
    owner: str = Field("", max_length=128)
    domain_id: str = Field("", max_length=32)
    reason: str = Field(min_length=2, max_length=500)


def _assets(c: Connection) -> list[tuple[str, dict]]:
    return [(k, a) for k, (_, t, _) in TABLES.items() for a in db.all_docs(c, t) if a.get("status") != "retired"]


def unclaimed(c: Connection, sc: access.Scope) -> list[dict]:
    """没有归属的资产，带上建议归属。"""
    docs = _assets(c)
    apps, domains = ({a["id"]: a for k, a in docs if k == kind} for kind in ("app", "domain"))
    agents = [a for k, a in docs if k == "agent"]
    used = nhi._users_of(c)
    state = nhi.owner_check(c)
    at = {(k, r.id): r.updated_at for k, (_, t, _) in TABLES.items() for r in c.execute(select(t.c.id, t.c.updated_at))}
    out = []

    def check(kind, label, a, domain, hint, name=""):
        owner = a.get("owner") or ""
        s = state(owner)
        why = [x for x in ({"missing": "没有负责人", "left": f"负责人 {owner} 已离职或被禁用"}.get(s, ""), "不属于任何资源域" if domain is not None and not domain else "") if x]
        if why:
            hint = hint or {}
            own = hint.get("owner") or ""
            out.append({"kind": kind, "kind_label": label, "id": a["id"], "name": name or a.get("name") or a["id"], "owner": owner, "domain_id": domain or "", "why": why, "no_owner": s != "ok", "no_domain": domain is not None and not domain,
                        "since": at.get((kind, a["id"])) or a.get("created_at") or "", "suggest": {"owner": own if state(own) == "ok" else "", "domain_id": hint.get("domain_id") or "", "why": hint.get("why", "")}})
    for kind, a in docs:
        label, _, scope = TABLES[kind]
        if scope and not sc.has(scope, a["id"]) or not scope and not sc.all:
            continue
        if kind == "agent":
            app = apps.get(a.get("app_id") or "") or {}
            check(kind, label, a, a.get("domain_id") or app.get("domain_id") or "", {"owner": app.get("owner"), "domain_id": app.get("domain_id"), "why": f"所属应用 {app['name']}" if app else ""})
        elif kind == "server":
            callers = [x for x in agents if a["id"] in (x.get("allowed_servers") or [])]
            homes = [apps.get(x.get("app_id") or "", {}).get("domain_id") or x.get("domain_id") or "" for x in callers]
            best = max(set(homes) - {""}, key=homes.count, default="")
            check(kind, label, a, a.get("domain_id") or "", {"owner": callers[0].get("owner") if callers else "", "domain_id": best, "why": f"{callers[0]['name']} 等 {len(callers)} 个 Agent 在用" if callers else ""})
        elif kind == "domain":
            check(kind, label, a, None, {})
        else:
            own = [x for x in agents if x.get("app_id") == a["id"]]
            check(kind, label, a, a.get("domain_id") or "", {"owner": (domains.get(a.get("domain_id") or "") or {}).get("owner") or (own[0].get("owner") if own else ""), "why": "资源域或名下 Agent 的负责人"})
    if sc.all:
        for r in c.execute(select(db.credentials).where(db.credentials.c.status == "active")):
            who = (used.get(r.ref) or [{}])[0]
            check("credential", "凭据", {"id": r.id, "name": r.name or r.ref, "owner": r.owner, "created_at": r.created_at}, None, {"owner": who.get("owner"), "why": f"{who['id']} 在用" if who.get("id") else ""})
    return sorted(out, key=lambda x: (not x["no_owner"], x["kind"], x["id"]))


def _next(state, domain: dict, gone: str) -> str:
    return next((x for x in [domain.get("owner") or "", *(domain.get("backups") or [])] if x and x != gone and state(x) == "ok"), "")


def hand_over(store, c: Connection) -> int:
    """负责人不在了的，交给资源域里下一个还在职的人。资源域自己先换，再轮到域里的资产。"""
    docs, n, state = _assets(c), 0, nhi.owner_check(c)
    domains = {a["id"]: a for k, a in docs if k == "domain"}
    apps = {a["id"]: a for k, a in docs if k == "app"}
    used = nhi._users_of(c)
    gone = {o for o in {a.get("owner") or "" for _, a in docs} | set(c.execute(select(db.credentials.c.owner)).scalars()) if state(o) == "left"}
    if not gone:
        return 0

    def tell(label, target, old, new):
        nonlocal n
        n += 1
        admin_event(store, c, SYSTEM, "owner.handover", target, f"{label}的负责人 {old} 已离职或被禁用，按资源域的顺序移交给 {new}")
        notify.owner_notice(store, c, "资产移交给你负责", target, f"{label} {target} 原来由 {old} 负责，他已离职或被禁用。请核对用途和权限", new)
    for d in domains.values():
        if d.get("owner") in gone and (new := _next(state, d, d["owner"])):
            old, d["owner"] = d["owner"], new
            d["backups"] = [x for x in d.get("backups") or [] if x != new and state(x) == "ok"]
            db.put_doc(c, db.domains, d["id"], d)
            tell("资源域", d["id"], old, new)
    for kind, a in docs:
        home = domains.get(a.get("domain_id") or apps.get(a.get("app_id") or "", {}).get("domain_id") or "")
        if kind != "domain" and a.get("owner") in gone and home and (new := _next(state, home, a["owner"])):
            db.put_doc(c, TABLES[kind][1], a["id"], {**a, "owner": new})
            tell(TABLES[kind][0], a["id"], a["owner"], new)
            store.bump(c)
            a["owner"] = new
    for r in c.execute(select(db.credentials).where(db.credentials.c.status != "recycled", db.credentials.c.owner.in_(gone))).all():
        # 凭据跟着在用它的资产走
        if new := next((u["owner"] for u in used.get(r.ref) or [] if u.get("owner") and u["owner"] not in gone and state(u["owner"]) == "ok"), ""):
            c.execute(update(db.credentials).where(db.credentials.c.id == r.id).values(owner=new))
            tell("凭据", r.name or r.ref, r.owner, new)
    return n


def remind(store, c: Connection):
    last = store.get_kv(c, "claims_reminded")
    if last and last > nhi._ago(days=REMIND_DAYS):
        return
    rows = unclaimed(c, access.Scope(c, None))
    new = c.execute(select(func.count()).select_from(db.discovered).where(db.discovered.c.status == "new")).scalar() or 0
    if not rows and not new:
        return
    store.set_kv(c, "claims_reminded", now_iso())
    kinds: dict[str, int] = {}
    for r in rows:
        kinds[r["kind_label"]] = kinds.get(r["kind_label"], 0) + 1
    text = "、".join(f"{k} {n} 个" for k, n in kinds.items()) or "没有"
    notify.to_role(store, c, access.SYSADMIN, "有资产等待认领", [["没有归属", text], ["发现了还没登记", f"{new} 个"]], "assets/claims")
    nhi.identity_event(store, c, "claims.remind", "claims", f"每周提醒：没有归属的 {text}；还没登记的 {new} 个")


def register(app, store, settings, need, within):
    @app.get("/api/claims")
    def claims(user: dict = Depends(need("claims", "view", True))):
        with store.read() as c:
            sc = within(c, user)
            moved = [json.loads(p) for p in c.execute(select(db.events.c.payload).where(db.events.c.event_type == "admin", db.events.c.user_id == "system").order_by(db.events.c.seq.desc()).limit(200)).scalars()] if sc.all else []
            return {"items": unclaimed(c, sc), "domains": [{"id": d["id"], "name": d["name"]} for d in db.all_docs(c, db.domains) if sc.all or d["id"] in sc.domains], "reminded": store.get_kv(c, "claims_reminded"),
                    "moved": [{k: x[k] for k in ("id", "ts", "target", "detail")} for x in moved if x.get("action") == "owner.handover"][:20]}

    @app.post("/api/claims")
    def claim(body: ClaimIn, user: dict = Depends(need("claims", scoped=True))):
        owner = user["id"] if body.owner == "me" else body.owner.strip()
        if not owner and not body.domain_id:
            raise Problem(422, "至少要填负责人或资源域")
        with store.write() as c:
            sc = within(c, user)
            access.check_domain(c, body.domain_id)
            if body.domain_id:
                sc.need_domain(body.domain_id)
            if owner and nhi.owner_state(c, owner) != "ok":
                raise Problem(422, f"{owner} 已离职或被禁用，不能当负责人")
            for x in body.items:
                kind, xid = str(x.get("kind")), str(x.get("id"))
                if kind == "credential":
                    if not sc.all:
                        raise Problem(403, "凭据要由管全部范围的人来认领")
                    nhi.need_credential(c, xid)
                    if owner:
                        c.execute(update(db.credentials).where(db.credentials.c.id == xid).values(owner=owner))
                elif kind in TABLES:
                    label, t, scope = TABLES[kind]
                    doc = db.get_doc(c, t, xid)
                    if not doc:
                        raise Problem(404, f"没有这个{label}：{xid}")
                    if scope:
                        sc.need(scope, xid)
                    elif not sc.all:
                        raise Problem(403, "资源域要由管全部范围的人来改")
                    db.put_doc(c, t, xid, {**doc, **({"owner": owner} if owner else {}), **({"domain_id": body.domain_id} if body.domain_id and scope else {})})
                else:
                    raise Problem(422, "不认识的资产类型")
                admin_event(store, c, user, "asset.claim", xid, f"{'负责人：' + owner if owner else ''}{'；' if owner and body.domain_id else ''}{'资源域：' + body.domain_id if body.domain_id else ''}。{body.reason}")
            store.bump(c)
        return {"ok": True}
