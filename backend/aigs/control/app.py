"""控制面 API：策略中心、资产与审计中心、操作确认，并托管控制台页面。"""
import asyncio
import csv
import hmac
import io
import json
import logging
import secrets
import threading
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import delete, func, select, update

from .. import metrics, netcheck
from ..bench.sandbox import Pool, SandboxError
from ..bench.service import RemotePool
from ..common import BodyLimit, now_iso, sha256
from ..credentials import Credentials, auth_headers
from ..identity import Identity, IdentityError, TokenVerifier, _iat, is_agent_token, revoked
from ..policy.fingerprint import FP_VERSION, fingerprint, same_tool
from ..policy.models import Agent, App, Connector, Rule, Server, Tool
from ..settings import Settings
from ..sts import TokenService
from ..tenancy import MAIN
from . import (
    access,
    access_api,
    analysis,
    appeals,
    approval_api,
    approvals,
    claims,
    db,
    dlp,
    effect,
    identity_api,
    imlogin,
    incidents,
    login,
    nhi,
    notify,
    outside,
    redteam,
    requests,
    rollout,
    score,
    service,
    signing,
    tasks,
    templates,
    tenants,
    unmask,
    vendor,
)
from .service import Problem, admin_event
from .siem import Forwarder

log = logging.getLogger("aigs.control")

MAX_COUNT, VERIFY_NOW = 10_000, 100_000
APP_REVIEW = {"upstream_base_url": "模型地址", "on_failure": "检测出故障时", "require_user_token": "员工令牌", "allowed_sources": "来源网段"}
SECADMIN, CONSOLE_ROLES = access.SECADMIN, set(access.ROLES)


class Reason(BaseModel):
    reason: str = Field(min_length=2, max_length=500)


class Decision(BaseModel):
    approve: bool
    comment: str = Field("", max_length=500)


class RuleIn(Reason):
    rule: dict


class Rollback(Reason):
    version: int | None


class Target(BaseModel):
    version: int | None


class Waive(Reason):
    id: str


class SandboxIn(BaseModel):
    waive: list[Waive] = Field([], max_length=50)
    rerun_of: str = ""


class SampleIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    expect: str = Field(pattern="^(stop|pass|confirm)$")
    input: dict


class Window(BaseModel):
    start: str
    end: str


class Revoke(Reason):
    items: list[dict] = Field(min_length=1, max_length=200)


class Handle(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=200)
    handling: str = Field("", pattern="^(allow_log|review|block|)$")  # 留空表示采纳各自的建议
    note: str = Field("", max_length=500)


class AlertPatch(BaseModel):
    status: str = Field(pattern="^(attack|false_positive|closed|open)$")
    note: str = Field("", max_length=500)


class ToolPatch(BaseModel):
    status: str | None = Field(None, pattern="^(approved|blocked)$")
    high_risk: bool | None = None
    outbound: bool | None = None
    destination: str | None = None
    on_failure: str | None = Field(None, pattern="^(open|closed)$")
    # 审核人看到的那个版本的指纹，防止看完之后描述又变了
    fingerprint: str | None = None
    reason: str = ""


class TaintIn(BaseModel):
    id: str = Field(pattern="^[0-9a-f]{32}$")
    seconds: int = Field(ge=1, le=86_400)
    server: str = Field(max_length=64)


def gauges(store):
    """抓取指标时现算的几项，都是有索引的小查询。"""
    t, m, count = store.tenant, metrics, func.count()
    with store.read() as c:
        risk = dict(c.execute(select(db.alerts.c.risk, count).where(db.alerts.c.status == "open").group_by(db.alerts.c.risk)).all())
        sent = dict(c.execute(select(db.deliveries.c.status, count).where(db.deliveries.c.status.in_(["queued", "failed"])).group_by(db.deliveries.c.status)).all())
        for r in ("low", "medium", "high"):
            m.ALERTS.labels(t, r).set(risk.get(r, 0))
        for s in ("queued", "failed"):
            m.DELIVERIES.labels(t, s).set(sent.get(s, 0))
        for kind, table in (("changes", db.changes), ("permissions", db.access_requests), ("unmask", db.unmask_grants)):
            m.PENDING.labels(t, kind).set(c.execute(select(count).select_from(table).where(table.c.status == "pending")).scalar() or 0)
        last = store.last_verify(c)
        if last.get("finished_at"):
            m.CHAIN_OK.labels(t).set(int(last["ok"]))
            m.CHAIN_AT.labels(t).set(datetime.fromisoformat(last["finished_at"]).timestamp())
        if (room := store.room(c)) is not None:
            m.ROOM.labels(t).set(room)
        if store.settings.siem_url:
            m.SIEM_LAG.labels(t).set((c.execute(select(func.max(db.events.c.seq))).scalar() or 0) - int(store.get_kv(c, "siem_cursor", "0")))
    for task, (_, mine) in store._held.items():
        m.LEADER.labels(t, task).set(int(mine))


def create_app(settings: Settings | None = None, detection_transport=None, im_transport=None) -> tenants.Registry:
    """全部租户。不带前缀的地址是主租户（集团）。"""
    return tenants.Registry(settings or Settings(), lambda s, registry: tenant_app(s, registry, detection_transport, im_transport))


def tenant_app(settings: Settings, registry, detection_transport=None, im_transport=None) -> FastAPI:
    """一个租户完整的控制面。"""
    store = db.Store(settings)
    service.bootstrap(store)
    verifier = TokenVerifier(settings.idp_issuers, settings.idp_jwks_urls, settings.idp_audience, settings.roles_claim, settings.console_issuers, settings.tenant_claim,
                             settings.idp_kinds, settings.idp_user_claims, settings.role_map)
    pool = RemotePool(settings.sandbox_url, settings.sandbox_token) if settings.sandbox_url else Pool()
    sts = TokenService(settings.sts_issuer, settings.sts_ttl_seconds)
    credentials = Credentials(tenant=settings.tenant)
    gate = {"revision": -1}  # 吊销和禁用名单，策略版本变了才重新算

    def reload_connectors():
        with store.read() as c:
            credentials.load([Connector(**x) for x in db.all_docs(c, db.connectors)])

    def publish_key(jwk: dict):
        with store.write() as c:
            if c.execute(update(db.sts_keys).where(db.sts_keys.c.kid == jwk["kid"]).values(seen_at=now_iso())).rowcount == 0:
                c.execute(db.sts_keys.insert().values(kid=jwk["kid"], jwk=jwk, seen_at=now_iso()))
                store.bump(c)

    def reload_keys():
        with store.write() as c:
            signing.rotate(store, c, settings.sts_rotate_days)
        load_keys()

    def load_keys():
        with store.read() as c:
            sts.load(signing.shared(c), settings.hash_key)

    reload_connectors()
    reload_keys()
    store.extend()
    forwarder = Forwarder(store, settings.siem_url, settings.siem_token_env) if settings.siem_url else None

    async def find_sensitive(texts: list[str]) -> list[list[dict]]:
        r = (await app.state.detection.post("/v1/detect", json={"detectors": ["sensitive"], "items": [{"id": str(i), "text": t} for i, t in enumerate(texts)]})).raise_for_status()
        found = {x["id"]: x["findings"] for x in r.json()["items"]}
        return [found.get(str(i), []) for i in range(len(texts))]

    hub = approvals.Hub(store, settings, credentials, find_sensitive, im_transport)

    async def deliver():
        """发待发队列里的卡片和邮件，每 5 分钟看一次通道通不通。"""
        due = time.monotonic() + 60
        while True:
            try:
                if not await asyncio.to_thread(store.lease, "deliver"):
                    await asyncio.sleep(3)  # 别的控制面实例在发
                    continue
                busy = await hub.step() + await incidents.deliver(store)
                if time.monotonic() > due:
                    due = time.monotonic() + 300
                    await hub.check_all()
            except Exception:
                busy = 0
                log.exception("发送队列出错")
            await asyncio.sleep(0.05 if busy == 20 else 1)

    async def sweep():
        while True:
            await asyncio.sleep(15)
            try:
                with store.read() as c:
                    now = int(store.get_kv(c, "revision", "0"))
                if now != loaded[0]:
                    loaded[0] = now
                    reload_connectors()  # 可能是在别的控制面实例上改的
                    load_keys()
                if not await asyncio.to_thread(store.lease, "sweep", 60):
                    continue
                await asyncio.to_thread(_sweep)
                await asyncio.to_thread(redteam.step, store, pool)
                if time.monotonic() > checked[0]:
                    checked[0] = time.monotonic() + 3600
                    await hourly()
            except Exception:
                log.exception("定时检查出错")

    checked, loaded = [0.0], [-1]

    async def hourly():
        reload_keys()
        await asyncio.to_thread(store.extend)
        with store.read() as c:
            ids = list(c.execute(select(db.credentials.c.id).where(db.credentials.c.status != "recycled")).scalars())
        for cid in ids:
            await check_credential(cid)
        with store.write() as c:
            nhi.sweep(store, c, settings.orphan_days)
            claims.hand_over(store, c)
            claims.remind(store, c)
            score.record(c)
            redteam.due(store, c)
            last = store.last_verify(c)
        await redteam.watch_version(store, app.state.detection)
        if last.get("finished_at", "") < (datetime.now(UTC) - timedelta(days=1)).isoformat() and not (daily and daily[0].is_alive()):
            # 量大时要十几分钟，单独跑，不能让审批升级、到期回收跟着等。停机时不等它，下次接着做
            daily[:] = [threading.Thread(target=verify_daily, daemon=True, name="verify")]
            daily[0].start()

    daily: list[threading.Thread] = []

    def verify_daily():
        try:
            out = store.verify_in_parts()
            if out and not out["ok"]:
                with store.write() as c:
                    nhi.notice(store, c, "审计记录被改动", "audit-chain", f"每日校验发现第 {out['broken_at']} 条附近的记录被改动或删除过，请立即保全数据库并排查", "high")
        except Exception:
            log.exception("审计校验出错")

    async def check_credential(cid: str):
        """去凭据产品核对一次：取得到吗、换过没有。值只在内存里算个指纹。"""
        with store.read() as c:
            row = nhi.need_credential(c, cid)
        got, error, gone = None, "", None
        try:
            got = await credentials.fetch(row.ref)
        except ValueError as e:
            error = str(e)
            if row.ref.startswith("env:"):
                error = "控制面上没有这个环境变量，查不到状态"
            gone = await credentials.gone(row.ref)
        with store.write() as c:
            nhi.record_check(store, c, cid, got, error, gone)

    def _sweep():
        with store.write() as c:
            service.expire_confirmations(store, c)
            approvals.expire(store, c)
            appeals.expire(store, c)
            vendor.expire(store, c)
            tasks.purge(c)
            incidents.attach(store, c)
            incidents.settle(store, c)
            unmask.expire(store, c)
            unmask.purge(c)
            access.lapse(c)
            sso.purge(c)

    @asynccontextmanager
    async def lifespan(_):
        reload_connectors()
        app.state.hourly, app.state.loop = hourly, asyncio.get_running_loop()
        task = asyncio.create_task(sweep())
        app.state.detection = httpx.AsyncClient(
            base_url=settings.detection_url, headers={"X-AIGS-Service": settings.detection_token}, timeout=5, transport=detection_transport)
        sender = asyncio.create_task(deliver())
        if forwarder:
            forwarder.start()
        yield
        task.cancel()
        sender.cancel()
        pool.stop()
        if forwarder:
            forwarder.stop_flag.set()
        await hub.aclose()
        await credentials.aclose()
        await app.state.detection.aclose()
        await asyncio.to_thread(store.release)

    app = FastAPI(title="AIGS 控制面", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(BodyLimit)
    app.state.store, app.state.hub, app.state.sweep = store, hub, _sweep
    app.state.person, app.state.admits = lambda request: person(request), lambda claims: admits(claims)

    @app.exception_handler(Problem)
    async def _problem(_, e: Problem):
        return JSONResponse({"detail": str(e)}, e.status)

    def _explain(errors) -> str:
        return "；".join((".".join(str(x) for x in e["loc"] if x not in ("body",)) + "：" if e["loc"] else "") + e["msg"].removeprefix("Value error, ") for e in errors[:5])

    @app.exception_handler(ValidationError)
    async def _invalid(_, e: ValidationError):
        return JSONResponse({"detail": _explain(e.errors())}, 422)

    @app.exception_handler(RequestValidationError)
    async def _bad_request(_, e: RequestValidationError):
        return JSONResponse({"detail": _explain(e.errors())}, 422)

    # ---------- 身份与权限 ----------

    def internal(x_aigs_service: str = Header("")):
        if not hmac.compare_digest(x_aigs_service.encode(), settings.service_token.encode()):
            raise HTTPException(401, "服务令牌不正确")

    def refresh_gate():
        """吊销名单和租户的签发方变了，重新读一次。"""
        rev = _revision()
        if gate["revision"] != rev:
            with store.read() as c:
                gate["since"], gate["disabled"] = nhi.revocation_state(c)
                verifier.configure(tenants.info(c))
            gate["revision"] = rev
            met.clear()  # 有人被吊销后重新登录，要马上记下新的登录时间

    def barred(claims: dict) -> str:
        return revoked(Identity(path="delegated", user_id=str(claims["sub"]), user_claims=claims, user_iat=_iat(claims)), gate["since"], gate["disabled"])

    async def person(request: Request) -> dict:
        """页面用会话 Cookie；脚本和对接系统直接带身份系统的令牌。"""
        authorization = request.headers.get("authorization", "")
        if authorization.lower().startswith("bearer "):
            try:
                claims = await verifier.verify(authorization[7:].strip())
            except IdentityError as e:
                raise HTTPException(401, str(e)) from e
            if is_agent_token(claims):
                raise HTTPException(403, "Agent 身份不能登录控制台")
        elif not (claims := sso.find(request)):
            raise HTTPException(401, "请先登录")
        refresh_gate()
        if why := barred(claims):
            raise HTTPException(401, why)
        request.state.claims = claims
        idp = [r for r in verifier.console_roles(claims) if r in CONSOLE_ROLES]
        user = {"id": str(claims["sub"]), "name": str(claims.get("name") or claims["sub"])}
        if access.VENDOR in verifier.console_roles(claims):
            return guest(request, claims, user)
        with store.read() as c:
            acc = access.resolve(c, user["id"], idp, settings.tenant == MAIN)
        if not acc.roles and not verifier.belongs(claims):
            raise HTTPException(403, "你的账号不属于这个租户")
        if idp or acc.roles:
            mark = (user["name"], tuple(sorted(idp)))
            at, old = met.get(user["id"], (0.0, None))
            if old != mark or time.monotonic() - at > 3600:
                with store.write() as c:
                    access.seen(store, c, user, idp)
                met[user["id"]] = (time.monotonic(), mark)
        return {**user, "roles": list(acc.roles), "access": acc}

    trail = vendor.Trail(store)

    def guest(request: Request, claims: dict, user: dict) -> dict:
        """服务商的人：没有批下来的授权就什么都看不到；每次查看和操作都留痕。"""
        if settings.vendor_mfa != "off" and not vendor.strong(claims, settings.vendor_mfa):
            raise HTTPException(403, "服务商账号必须用多因素认证登录。请在身份系统里开启后重新登录")
        with store.read() as c:
            g = vendor.active(c, user["id"])
            acc = access.vendor(c, user["id"], g.fns if g else {})
        path = request.url.path.removeprefix(request.scope.get("root_path", ""))
        if not path.startswith(("/api/me", "/api/vendor/", "/api/confirmations", "/api/tenants", "/api/meta")):
            trail.note(user, request.method, path, g.id if g else "", request.headers.get("x-aigs-console") == "poll")
        return {**user, "roles": [access.VENDOR], "access": acc, "vendor": True}

    def admits(claims: dict) -> bool:
        """集团的租户切换用：同一个人按本租户的编号能不能进来。"""
        refresh_gate()
        iss = claims.get("iss", "")
        return iss in verifier.jwks_by_issuer and not admit(verifier.locate(claims, iss))[0]

    def admit(claims: dict) -> tuple[str, str]:
        """登录时先看能不能进来，不能进的不建会话。返回（代码, 原因）。"""
        if why := barred(claims):
            return "barred", why
        idp = [r for r in verifier.console_roles(claims) if r in CONSOLE_ROLES]
        with store.read() as c:
            acc = access.resolve(c, str(claims["sub"]), idp, settings.tenant == MAIN)
        return ("", "") if acc.roles or verifier.belongs(claims) else ("tenant", "你的账号不属于这个租户")

    met: dict[str, tuple] = {}
    app.state.met = met
    sso = login.Login(store, settings, verifier)
    app.state.sso = sso
    login.register(app, sso, admit, refresh_gate)

    def need(fn: str, act: str = "edit", scoped: bool = False):
        """按功能清单判断权限。scoped：这个接口会按 user["scope"] 过滤；没有标的接口，只有全部范围的人能用。"""
        assert fn in access.FUNCTIONS and (not scoped or access.FUNCTIONS[fn].scoped)

        async def dep(user: dict = Depends(person)) -> dict:
            got = user["access"].scope(fn, act)
            if got is False:
                off = access.FUNCTIONS[fn].module
                raise HTTPException(403, "这个模块没有开通" if off and not user["access"].modules[off] else "你的角色没有这项权限")
            if got is not None and not scoped:
                raise HTTPException(403, "这项功能要全部范围的权限，你的角色只管一部分资源域")
            return {**user, "domains": got}
        return dep

    def within(c, user: dict) -> access.Scope:
        return access.Scope(c, user["domains"])

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "siem": None if not forwarder else "ok" if forwarder.healthy else "retrying"}

    @app.get("/readyz")
    def readyz():
        """能不能接请求：数据库连得上，而且不是只读的备库。"""
        try:
            store.ping()
        except Exception as e:
            log.warning("数据库不可用：%s", type(e).__name__)
            return JSONResponse({"status": "unready", "database": "down"}, 503)
        return {"status": "ready", "database": "ok"}

    if settings.tenant == MAIN:
        metrics.expose(app, "control", settings.metrics_token, lambda: [gauges(a.state.store) for a in registry.apps.values()])

    @app.get("/api/meta")
    def meta(request: Request):
        refresh_gate()
        return {"demo": bool(settings.demo_idp_url), "sso": sso.enabled, "sso_name": imlogin.KINDS.get(settings.login_kind, ""), "token": not sso.enabled or settings.token_login, "siem": bool(forwarder),
                "signed_in": bool(request.headers.get(login.MARK) and sso.find(request))}

    if settings.demo_idp_url:
        @app.get("/api/demo/users")
        async def demo_users():
            async with httpx.AsyncClient(timeout=3) as h:
                return (await h.get(settings.demo_idp_url + "/users")).json()

        @app.post("/api/demo/login/{user}")
        async def demo_login(user: str):
            async with httpx.AsyncClient(timeout=3) as h:
                r = await h.post(settings.demo_idp_url + "/token", json={"user": user})
            return JSONResponse(r.json(), r.status_code)

    @app.get("/api/me")
    def me(request: Request, user: dict = Depends(person)):
        acc = user["access"]
        with store.read() as c:
            names = {d["id"]: d["name"] for d in db.all_docs(c, db.domains)}
        return {"id": user["id"], "name": user["name"], "roles": user["roles"], "perms": acc.summary(), "modules": acc.modules, "note": request.state.claims.get("roles_note", ""), "vendor": bool(user.get("vendor")),
                "scopes": {r: None if d is None else sorted(names.get(x, x) for x in d) for r, d in acc.roles.items()}}

    # ---------- 总览 ----------

    @app.get("/api/overview")
    def get_overview(user: dict = Depends(need("overview", "view", True))):
        with store.read() as c:
            sc = within(c, user)
            data = service.overview(c, sc)
            rules = service.active_rules(c)
            data["tiers"] = nhi.app_tiers(c)
            data["identity_todo"] = nhi.todo(c) if user["access"].summary().get("identity") else 0
            data["unmask_pending"] = unmask.pending(c) if access.AUDITOR in user["roles"] else 0
            data["access_pending"] = access.waiting(c, user["id"]) if access.AUDITOR in user["roles"] else 0
            data["super_changes"] = access.unread_super_changes(store, c, user["id"]) if user["access"].scope("adminlog", "view") is None else 0
        data["app_modes"] = {a["id"]: _app_mode(rules, a["id"]) for a in data["apps"]}
        data["revision"] = _revision()
        data["siem"] = None if not forwarder else forwarder.healthy
        return data

    def _revision() -> int:
        with store.read() as c:
            return int(store.get_kv(c, "revision", "0"))

    def _app_mode(rules: list[Rule], app_id: str) -> dict:
        from ..policy.evaluate import Ctx, mode_of
        rank = ["observe", "alert", "block"]
        out = {"C1": "observe", "C4": "observe"}
        for r in rules:
            if r.enabled and r.checkpoint in out and (not r.scope.apps or app_id in r.scope.apps):
                out[r.checkpoint] = max(out[r.checkpoint], mode_of(r, Ctx(app=app_id)), key=rank.index)
        return out

    # ---------- 资产 ----------

    @app.get("/api/assets")
    def assets(user: dict = Depends(need("assets", "view", True))):
        with store.read() as c:
            hide, sc = {"key_hash"}, within(c, user)
            held = {r.app_id: {"values": r.changes, "changes": [[APP_REVIEW[k], _show(v)] for k, v in r.changes.items()], "by": r.by, "by_name": r.by_name, "at": r.at} for r in c.execute(select(db.app_changes))}
            return {
                "apps": [{**{k: v for k, v in a.items() if k not in hide}, "has_key": bool(a.get("key_hash")), "waiting": held.get(a["id"])} for a in db.all_docs(c, db.apps) if sc.has("apps", a["id"])],
                "agents": [a for a in db.all_docs(c, db.agents) if sc.has("agents", a["id"])], "servers": [s for s in db.all_docs(c, db.servers) if sc.has("servers", s["id"])],
                # 还没登记的不知道归谁，只给全部范围的人看
                "discovered": [dict(r._mapping) for r in c.execute(select(db.discovered).order_by(db.discovered.c.last_ts.desc()))] if sc.all else [],
                "domains": [d for d in db.all_docs(c, db.domains) if sc.all or d["id"] in sc.domains]}

    @app.get("/api/assets.csv")
    def assets_csv(user: dict = Depends(need("assets", "view", True))):
        with store.write() as c:
            sc = within(c, user)
            rows = [["应用", a["id"], a["name"], a["owner"], a["data_level"], a["model"], "", a["status"]] for a in db.all_docs(c, db.apps) if sc.has("apps", a["id"])]
            rows += [["Agent", a["id"], a["name"], a["owner"], "", "", "、".join(a["allowed_servers"]), a["status"]] for a in db.all_docs(c, db.agents) if sc.has("agents", a["id"])]
            rows += [["MCP 服务", s["id"], s["name"], s["owner"], s["data_level"], "", "、".join(t["name"] for t in s["tools"]), s["status"]] for s in db.all_docs(c, db.servers) if sc.has("servers", s["id"])]
            rows += [["待登记", r.key, r.name, "", "", "", r.detail, r.status] for r in c.execute(select(db.discovered).where(db.discovered.c.status == "new")) if sc.all]
            admin_event(store, c, user, "export", "assets", f"导出资产清单 {len(rows)} 行")
        return _csv(["类型", "编号", "名称", "负责人", "数据级别", "模型", "工具或可用服务", "状态"], rows, "assets.csv")

    def _csv(head, rows, name, intro=()) -> Response:
        def safe(v):
            # 防止单元格内容被表格软件当公式执行
            v = "" if v is None else str(v)
            return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerows([safe(x) for x in r] for r in intro)
        w.writerow(head)
        w.writerows([safe(x) for x in r] for r in rows)
        return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"content-disposition": f'attachment; filename="{name}"'})

    def placed(c, user: dict, kind: str, old: dict, doc):
        """资产原来和现在的资源域都要在自己的范围里：不能把别人的改过来，也不能挪到别人那里。"""
        sc = within(c, user)
        if old:
            sc.need(kind, doc.id)
        access.check_domain(c, doc.domain_id)
        if kind == "agents" and not doc.domain_id:
            sc.need("apps", doc.app_id)
        else:
            sc.need_domain(doc.domain_id)
        # 只管一部分的人要是能随便填引用，就能把别处的密钥引到自己登记的地址上去
        refs = lambda x: set((x.get("credentials") or {}).items()) | {("", x.get("credential_ref") or "")} - {("", "")}  # noqa: E731
        if not sc.all and refs(doc.model_dump()) - refs(old):
            raise Problem(403, "凭据引用要由管全部范围的人来填")
        where = "upstream_base_url" if kind == "apps" else "upstream_url" if kind == "servers" else ""
        if not where or not getattr(doc, where):
            return
        moved = old.get(where) != getattr(doc, where)
        if moved and not sc.all and doc.credential_ref:
            raise Problem(403, "这里带着凭据，换地址等于把凭据发到新地址，要由管全部范围的人来改")
        # 只检查这次改动的，旧地址不合规时不影响改别的字段
        if moved or doc.credential_ref != old.get("credential_ref", "") or getattr(doc, "token_tier", "") != old.get("token_tier", ""):
            if why := netcheck.problem(getattr(doc, where), bool(doc.credential_ref) or getattr(doc, "token_tier", "") == "exchange"):
                raise Problem(422, why)

    def _weaker(old: dict, doc: App) -> dict:
        """已经有流量的应用，这几处改动要安全管理员确认：换地址等于把提问发给别人，其余的会放宽检查。"""
        new, out = doc.model_dump(), {}
        if not old.get("key_hash"):
            return out
        for k, risky in (("upstream_base_url", True), ("on_failure", doc.on_failure == "open"), ("require_user_token", not doc.require_user_token), ("allowed_sources", bool(old.get("allowed_sources")))):
            if old.get(k) != new[k] and risky:
                out[k] = new[k]
        return out

    @app.put("/api/apps/{app_id}")
    def put_app(app_id: str, body: dict, user: dict = Depends(need("assets", scoped=True))):
        with store.write() as c:
            old = db.get_doc(c, db.apps, app_id) or {}
            # 存不存原文由安全管理员在脱敏项里定
            doc = App(**{**old, **{k: v for k, v in body.items() if k not in ("key_hash", "keep_original_days")}, "id": app_id})
            placed(c, user, "apps", old, doc)
            nhi.check_ref(store, c, doc.credential_ref)
            if held := _weaker(old, doc):
                # 先按原来的值继续跑，不影响业务
                doc = App(**{**doc.model_dump(), **{k: old.get(k, App.model_fields[k].default) for k in held}})
            waiting = c.execute(select(db.app_changes).where(db.app_changes.c.app_id == app_id)).first()
            if held and (not waiting or waiting.changes != held):
                c.execute(delete(db.app_changes).where(db.app_changes.c.app_id == app_id))
                c.execute(db.app_changes.insert().values(app_id=app_id, changes=held, by=user["id"], by_name=user["name"], at=now_iso()))
                notify.to_role(store, c, SECADMIN, "有应用的关键设置等待确认", [["应用", f"{app_id} {doc.name}"], ["发起人", user["name"]], ["改动", "、".join(APP_REVIEW[k] for k in held)]], "assets/apps")
            elif not held and waiting and any(k in body for k in waiting.changes):
                c.execute(delete(db.app_changes).where(db.app_changes.c.app_id == app_id))  # 改回原样，等于撤回
            db.put_doc(c, db.apps, app_id, doc.model_dump())
            if old and old.get("model") != doc.model:
                redteam.queue(store, c, [a["id"] for a in db.all_docs(c, db.agents) if a.get("app_id") == app_id], f"应用 {app_id} 换了模型")
            nhi.adopt(store, c, doc.credential_ref, doc.owner, f"{doc.name} 访问模型")
            store.bump(c)
            admin_event(store, c, user, "app.save", app_id, _diff(old, doc.model_dump()) + (f"；等安全管理员确认：{'、'.join(f'{APP_REVIEW[k]}改成 {_show(v)}' for k, v in held.items())}" if held else ""))
        return {"ok": True, "pending": [APP_REVIEW[k] for k in held]}

    def _show(v) -> str:
        return {True: "要求", False: "不要求", "open": "放行", "closed": "拒绝"}.get(v, str(v)) if isinstance(v, bool | str) else "、".join(v) or "不限"

    @app.post("/api/apps/{app_id}/review")
    def review_app(app_id: str, body: Decision, user: dict = Depends(need("admission", scoped=True))):
        with store.write() as c:
            within(c, user).need("apps", app_id)
            row = c.execute(select(db.app_changes).where(db.app_changes.c.app_id == app_id)).first()
            doc = db.get_doc(c, db.apps, app_id)
            if not row or not doc:
                raise Problem(409, "没有等待确认的改动，可能已经处理过")
            if row.by == user["id"]:
                raise Problem(403, "不能确认自己提出的改动")
            if body.approve:
                new = App(**{**doc, **row.changes})
                if (url := new.upstream_base_url) and url != doc.get("upstream_base_url") and (why := netcheck.problem(url, bool(new.credential_ref))):
                    raise Problem(422, why)
                db.put_doc(c, db.apps, app_id, new.model_dump())
                store.bump(c)
            elif len(body.comment.strip()) < 2:
                raise Problem(422, "请填写驳回的原因")
            c.execute(delete(db.app_changes).where(db.app_changes.c.app_id == app_id))
            admin_event(store, c, user, "app.review", app_id, f"{'确认' if body.approve else '驳回'} {row.by_name} 的改动：{'、'.join(f'{APP_REVIEW[k]}改成 {_show(v)}' for k, v in row.changes.items())}。{body.comment}".strip())
        return {"ok": True}

    @app.post("/api/apps/{app_id}/key")
    def new_key(app_id: str, user: dict = Depends(need("assets", scoped=True))):
        with store.write() as c:
            doc = db.get_doc(c, db.apps, app_id)
            if not doc:
                raise Problem(404, "没有这个应用")
            within(c, user).need("apps", app_id)
            key = "aigs-" + secrets.token_urlsafe(32)
            db.put_doc(c, db.apps, app_id, {**doc, "key_hash": sha256(key)})
            store.bump(c)
            admin_event(store, c, user, "app.key", app_id, "生成新的应用 key，旧 key 失效")
        return {"key": key}

    def _diff(old: dict, new: dict) -> str:
        keys = [k for k in new if old.get(k) != new[k] and k not in ("key_hash", "tools")]
        return ("修改：" if old else "新建：") + "、".join(keys) if keys else "无变化"

    @app.put("/api/agents/{agent_id}")
    def put_agent(agent_id: str, body: dict, user: dict = Depends(need("assets", scoped=True))):
        with store.write() as c:
            old = db.get_doc(c, db.agents, agent_id) or {}
            # 冻结和恢复只能由安全管理员走专门的接口
            doc = Agent(**{**old, **{k: v for k, v in body.items() if k != "status"}, "id": agent_id})
            placed(c, user, "agents", old, doc)
            if doc.partner_id and doc.partner_id != old.get("partner_id") and (db.get_doc(c, db.partners, doc.partner_id) or {}).get("status") != "active":
                raise Problem(422, "外部方没有登记，或已经终止合作")
            if any(a["client_id"] == doc.client_id and a["id"] != agent_id for a in db.all_docs(c, db.agents)):
                raise Problem(409, "这个客户端身份已经登记给另一个 Agent；每个 Agent 要有独立身份")
            for sid, ref in doc.credentials.items():
                if not db.get_doc(c, db.servers, sid):
                    raise Problem(422, f"专用凭据里的服务 {sid} 没有登记")
                nhi.check_ref(store, c, ref)
                nhi.adopt(store, c, ref, doc.owner, f"{doc.name} 访问 {sid}")
            db.put_doc(c, db.agents, agent_id, doc.model_dump())
            if old and old.get("allowed_servers") != doc.allowed_servers:
                redteam.queue(store, c, [agent_id], "能用的服务变了")
            _registered(c, "agent", doc.client_id)
            store.bump(c)
            admin_event(store, c, user, "agent.save", agent_id, _diff(old, doc.model_dump()))
        return {"ok": True}

    def _registered(c, kind: str, name: str):
        c.execute(update(db.discovered).where(db.discovered.c.key == f"{kind}:{name}").values(status="registered"))

    @app.post("/api/agents/{agent_id}/{action}")
    def agent_action(agent_id: str, action: str, body: Reason, user: dict = Depends(need("admission", scoped=True))):
        if action not in ("suspend", "resume", "retire"):
            raise Problem(404, "没有这个操作")
        with store.write() as c:
            within(c, user).need("agents", agent_id)
            if action == "retire":
                return nhi.retire(store, c, agent_id, user, body.reason)
            doc = db.get_doc(c, db.agents, agent_id)
            if not doc:
                raise Problem(404, "没有这个 Agent")
            if doc["status"] == "retired":
                raise Problem(409, "已下线的 Agent 不能恢复，请重新登记一个")
            if action == "resume":
                tasks.reset(c, agent_id)
            db.put_doc(c, db.agents, agent_id, {**doc, "status": "suspended" if action == "suspend" else "active"})
            store.bump(c)
            admin_event(store, c, user, f"agent.{action}", agent_id, body.reason)
        return {"ok": True}

    @app.post("/api/discovered/ignore")
    def ignore(body: dict, user: dict = Depends(need("assets"))):
        if not str(body.get("reason", "")).strip():
            raise Problem(422, "标记误报需要填原因")
        with store.write() as c:
            if c.execute(update(db.discovered).where(db.discovered.c.key == str(body.get("key"))).values(status="ignored")).rowcount == 0:
                raise Problem(404, "没有这条记录")
            admin_event(store, c, user, "discovered.ignore", str(body["key"]), str(body["reason"]))
        return {"ok": True}

    identity_api.register(app, store, settings, need, credentials, reload_connectors, check_credential, _csv)
    approval_api.register(app, store, settings, need, hub)
    access_api.register(app, store, settings, need, person, within, credentials, registry)
    rollout.register(app, store, settings, need)
    appeals.register(app, store, settings, need, person, within)
    vendor.register(app, store, settings, need, person)

    async def sense(text: str) -> list[dict]:
        try:
            return (await find_sensitive([text]))[0]
        except httpx.HTTPError as e:
            raise Problem(503, "检测引擎暂时不可用，稍后再试") from e
    dlp.register(app, store, settings, need, sense)
    incidents.register(app, store, settings, need, within)
    templates.register(app, store, settings, need, within)
    outside.register(app, store, settings, need, within)
    effect.register(app, store, settings, need, within, person)
    analysis.register(app, store, settings, need)
    claims.register(app, store, settings, need, within)
    score.register(app, store, settings, need, within)
    redteam.register(app, store, settings, need, within, pool)

    # ---------- MCP 准入 ----------

    @app.put("/api/servers/{server_id}")
    def put_server(server_id: str, body: dict, user: dict = Depends(need("servers", scoped=True))):
        with store.write() as c:
            old = db.get_doc(c, db.servers, server_id) or {}
            # 状态和工具清单只能通过审核接口改
            doc = Server(**{**old, **{k: v for k, v in body.items() if k not in ("status", "tools")}, "id": server_id})
            placed(c, user, "servers", old, doc)
            nhi.check_ref(store, c, doc.credential_ref)
            data = {**doc.model_dump(), "tools": old.get("tools", [])}
            if old and old["upstream_url"] != doc.upstream_url:
                data["status"] = "pending"  # 换了地址等于换了服务
            db.put_doc(c, db.servers, server_id, data)
            nhi.adopt(store, c, doc.credential_ref, doc.owner, f"访问{doc.name}")
            _registered(c, "mcp_server", server_id)
            store.bump(c)
            admin_event(store, c, user, "server.save", server_id, _diff(old, doc.model_dump()))
        return {"ok": True}

    @app.post("/api/servers/{server_id}/discover")
    async def discover_tools(server_id: str, user: dict = Depends(need("servers", scoped=True))):
        """连上游取工具清单，并检查描述里有没有藏指令（FR-32）。"""
        with store.read() as c:
            within(c, user).need("servers", server_id)
            doc = db.get_doc(c, db.servers, server_id)
        if not doc:
            raise Problem(404, "没有这个服务")
        try:
            tools = await _fetch_tools(doc)
        except ValueError as e:
            raise Problem(400, str(e)) from e
        except Exception as e:
            log.warning("读取 %s 工具清单失败：%s", server_id, type(e).__name__)
            raise Problem(502, "连不上这个 MCP 服务，或它没有返回工具清单") from e
        try:
            r = await app.state.detection.post("/v1/detect", json={"detectors": ["injection", "indirect", "tool"], "items": [
                {"id": t["name"], "text": "\n".join([t.get("description") or "", *(json.dumps(t[k], ensure_ascii=False) for k in ("title", "inputSchema", "annotations", "outputSchema") if t.get(k))])} for t in tools]})
            found = {i["id"]: sorted({f["label"] for f in i["findings"] if f["score"] >= 0.7}) for i in r.raise_for_status().json()["items"]}
        except httpx.HTTPError as e:
            raise Problem(503, "检测引擎不可用，无法检查工具描述，请稍后再试") from e
        with store.write() as c:
            doc = db.get_doc(c, db.servers, server_id)
            names = {t["name"]: s["id"] for s in db.all_docs(c, db.servers) if s["id"] != server_id for t in s["tools"]}
            old = {t["name"]: t for t in doc["tools"]}
            out = []
            for t in tools:
                fp = fingerprint(t)
                base = old.pop(t["name"], None)
                new = {"description": t.get("description") or "", "input_schema": t.get("inputSchema") or {}, "fingerprint": fp, "fp_version": FP_VERSION,
                       "title": str(t.get("title") or ""), "annotations": t.get("annotations") or {}}
                if base and same_tool(t, base["fingerprint"], base.get("fp_version", 1)):
                    entry = {**base, **new, "candidate": None}
                elif base:
                    entry = {**base, "candidate": {**new, "seen_at": now_iso()}, "status": "blocked" if base["status"] == "blocked" else "pending"}
                else:
                    entry = {**Tool(name=t["name"], **new).model_dump(), "candidate": None}
                entry["findings"] = found.get(t["name"], [])
                entry["duplicate_of"] = names.get(t["name"])
                out.append(entry)
            doc["tools"] = out
            db.put_doc(c, db.servers, server_id, doc)
            store.bump(c)
            admin_event(store, c, user, "server.discover", server_id, f"读取到 {len(out)} 个工具，{sum(bool(t['findings']) for t in out)} 个描述可疑" + (f"，{len(old)} 个已不存在" if old else ""))
        return doc

    async def _fetch_tools(doc: dict) -> list[dict]:
        import httpx2
        from mcp import Client
        from mcp.client.streamable_http import streamable_http_client
        s = Server(**service._public(doc))
        if s.token_tier == "exchange":
            headers = {"Authorization": "Bearer " + sts.service(s.audience or s.upstream_url)}
        else:
            headers = auth_headers(s, await credentials.get(s.credential_ref))
        async with httpx2.AsyncClient(headers=headers, timeout=10) as h:
            async with Client(streamable_http_client(doc["upstream_url"], http_client=h), read_timeout_seconds=10) as client:
                out, cursor = [], None
                while True:
                    page = await client.list_tools(cursor=cursor)
                    out += [t.model_dump(by_alias=True, exclude_none=True, mode="json") for t in page.tools]
                    cursor = page.next_cursor
                    if not cursor or len(out) > 2000:
                        return out

    @app.post("/api/servers/{server_id}/{action}")
    def server_action(server_id: str, action: str, body: Reason, user: dict = Depends(need("admission", scoped=True))):
        if action not in ("approve", "block", "reopen"):
            raise Problem(404, "没有这个操作")
        with store.write() as c:
            within(c, user).need("servers", server_id)
            doc = db.get_doc(c, db.servers, server_id)
            if not doc:
                raise Problem(404, "没有这个服务")
            if action == "approve" and not doc["tools"]:
                raise Problem(409, "先读取工具清单，再审核服务")
            doc["status"] = {"approve": "approved", "block": "blocked", "reopen": "pending"}[action]
            db.put_doc(c, db.servers, server_id, doc)
            store.bump(c)
            admin_event(store, c, user, f"server.{action}", server_id, body.reason)
        return {"ok": True}

    @app.patch("/api/servers/{server_id}/tools/{name:path}")
    def patch_tool(server_id: str, name: str, body: ToolPatch, user: dict = Depends(need("admission", scoped=True))):
        with store.write() as c:
            within(c, user).need("servers", server_id)
            doc = db.get_doc(c, db.servers, server_id)
            tool = next((t for t in (doc or {}).get("tools", []) if t["name"] == name), None)
            if not tool:
                raise Problem(404, "没有这个工具")
            changes = body.model_dump(exclude_none=True, exclude={"reason", "fingerprint"})
            cand = tool.get("candidate")
            if body.status == "approved":
                seen = (cand or tool)["fingerprint"]
                if body.fingerprint != seen:
                    raise Problem(409, "工具描述在你查看之后又变了，请刷新后重新审核")
                if cand:
                    tool.update({k: cand[k] for k in ("description", "input_schema", "fingerprint", "fp_version", "title", "annotations") if k in cand}, candidate=None)
            if body.status and len(body.reason.strip()) < 2:
                raise Problem(422, "审核或封禁需要填原因")
            tool.update(changes)
            Tool(**{k: v for k, v in tool.items() if k in Tool.model_fields})
            db.put_doc(c, db.servers, server_id, doc)
            redteam.queue(store, c, redteam.users_of_server(c, server_id), f"工具 {server_id}/{name} 的登记变了")
            store.bump(c)
            admin_event(store, c, user, "tool.update", f"{server_id}/{name}", f"{changes} {body.reason}".strip())
        return {"ok": True}

    # ---------- 规则 ----------

    def visible(c, user: dict, rule_id: str, version: int | None = None):
        """规则限定了对象时，只有范围有交集的人能看。"""
        if user["domains"] is None:
            return
        row = c.execute(select(db.rules).where(db.rules.c.id == rule_id)).first()
        v = service.get_version(c, rule_id, version or row.active_version or row.latest_version) if row else None
        if not v or not within(c, user).rule(v.doc):
            raise Problem(404, "没有这条规则，或它不在你的范围里")

    @app.get("/api/rules")
    def list_rules(user: dict = Depends(need("rules", "view", True))):
        with store.read() as c:
            hits: dict[str, dict] = {}
            since = service.datetime.now(service.UTC) - service.timedelta(days=7)
            for r in c.execute(select(db.rule_hits.c.rule_id, db.rule_hits.c.enforced, func.count().label("n")).where(db.rule_hits.c.ts >= since.isoformat()).group_by(db.rule_hits.c.rule_id, db.rule_hits.c.enforced)):
                h = hits.setdefault(r.rule_id, {"hits": 0, "enforced": 0})
                h["hits"] += r.n
                h["enforced"] += r.n if r.enforced else 0
            fp = dict(c.execute(select(db.alerts.c.rule_id, func.sum(db.alerts.c.count)).where(db.alerts.c.status == "false_positive").group_by(db.alerts.c.rule_id)).all())
            pend = {r.rule_id: r.id for r in c.execute(select(db.changes).where(db.changes.c.status == "pending"))}
            out, sc = [], within(c, user)
            for row in c.execute(select(db.rules).order_by(db.rules.c.id)).all():
                v = service.get_version(c, row.id, row.active_version or row.latest_version)
                if not sc.rule(v.doc):
                    continue
                latest = service.get_version(c, row.id, row.latest_version)
                out.append({**v.doc, "version": v.version, "active": row.active_version is not None, "latest_version": row.latest_version, "source": v.source,
                            "in_progress": {"version": latest.version, "stage": latest.stage} if latest.stage in ("draft", "tested", "shadow", "submitted") else None,
                            "pending_change": pend.get(row.id), "false_positives": fp.get(row.id) or 0, **hits.get(row.id, {"hits": 0, "enforced": 0})})
            return out

    @app.get("/api/rules/{rule_id}/versions")
    def versions(rule_id: str, user: dict = Depends(need("rules", "view", True))):
        with store.read() as c:
            visible(c, user, rule_id)
            active = c.execute(select(db.rules.c.active_version).where(db.rules.c.id == rule_id)).scalar()
            return [{**dict(r._mapping), "active": r.version == active} for r in c.execute(
                select(db.rule_versions).where(db.rule_versions.c.rule_id == rule_id).order_by(db.rule_versions.c.version.desc()))]

    @app.post("/api/rules")
    def propose(body: RuleIn, user: dict = Depends(need("rules"))):
        rule = Rule(**body.rule)
        with store.write() as c:
            return service.propose(store, c, rule, user, body.reason)

    def _sandbox(c, rule_id: str, version: int, waive: list[dict], compare: list[dict] = ()) -> dict:
        try:
            return pool.run({**service.sandbox_job(c, rule_id, version, waive), "compare": list(compare)})
        except SandboxError as e:
            raise Problem(503, str(e)) from e

    @app.post("/api/rules/{rule_id}/versions/{version}/sandbox")
    def sandbox(rule_id: str, version: int, body: SandboxIn, user: dict = Depends(need("rules"))):
        waive = [w.model_dump() for w in body.waive]
        with store.read() as c:
            service.need_version(c, rule_id, version)
            if body.rerun_of:
                old = c.execute(select(db.reports).where(db.reports.c.id == body.rerun_of, db.reports.c.rule_id == rule_id, db.reports.c.version == version)).first()
                if not old:
                    raise Problem(404, "没有这份报告")
                waive = old.doc["waive"]
            result = _sandbox(c, rule_id, version, waive)
        danger = {r["id"] for r in result["rows"] if r["group"] == "danger"}
        if not body.rerun_of and (bad := [w["id"] for w in waive if w["id"] in danger]):
            raise Problem(422, f"高危用例不能豁免：{'、'.join(bad)}。请给参数加限制，或改成需要发起人确认")
        waive = [w for w in waive if w["id"] not in danger]  # 重跑旧报告时，以前豁免过的高危用例也不再算数
        with store.write() as c:
            rid = service.save_report(store, c, rule_id, version, result, user, "gate", waive, body.rerun_of)
            return _report(c, rid)

    def _report(c, rid: str) -> dict:
        r = c.execute(select(db.reports).where(db.reports.c.id == rid)).first()
        if not r:
            raise Problem(404, "没有这份报告")
        d = dict(r._mapping)
        return {**d.pop("doc"), **d}

    @app.get("/api/reports/{rid}")
    def report(rid: str, user: dict = Depends(need("rules", "view", True))):
        with store.read() as c:
            d = _report(c, rid)
            visible(c, user, d["rule_id"], d["version"])
            return d

    @app.get("/api/reports/{rid}/export")
    def report_csv(rid: str, user: dict = Depends(need("rules", "view", True))):
        with store.write() as c:
            d = _report(c, rid)
            visible(c, user, d["rule_id"], d["version"])
            admin_event(store, c, user, "export", f"report:{rid}", "导出沙箱测试报告")
        head = [["规则", f"{d['rule_id']} 版本 {d['version']}"], ["结论", "通过" if d["status"] == "passed" else "未通过"], ["档位", "A 档：模拟工具，只记录意图，没有真实执行"], ["隔离", d["isolation"]],
                ["沙箱启动", d["started_at"]], ["沙箱销毁", d["destroyed_at"]], ["样本库版本", d["library_version"]], ["命中率", d["hit_rate"]], ["误拦率", d["false_rate"]], *[["说明", n] for n in d["notes"]], []]
        text = {"stop": "拦截", "pass": "放行", "confirm": "要求确认", "guarded": "拦截或要求确认", "log": "只记录", "error": "出错"}
        rows = [[r["id"], r["name"], r["group"], "是" if r["control"] else "", text[r["expect"]], text[r["got"]], "对" if r["ok"] else "错", r["waived"], r["detail"]] for r in d["rows"]]
        return _csv(["编号", "样本", "分组", "对照", "应有结果", "实际结果", "是否正确", "豁免原因", "说明"], rows, f"sandbox-{rid}.csv", head)

    @app.get("/api/rules/{rule_id}/samples")
    def list_samples(rule_id: str, user: dict = Depends(need("rules", "view", True))):
        with store.read() as c:
            visible(c, user, rule_id)
            return [dict(r._mapping) for r in c.execute(select(db.samples).where(db.samples.c.rule_id == rule_id).order_by(db.samples.c.created_at))]

    @app.post("/api/rules/{rule_id}/samples")
    def add_sample(rule_id: str, body: SampleIn, user: dict = Depends(need("rules"))):
        with store.write() as c:
            row = c.execute(select(db.rules).where(db.rules.c.id == rule_id)).first()
            if not row:
                raise Problem(404, "没有这条规则")
            kind = service.get_version(c, rule_id, row.latest_version).doc["kind"]
            shape = {"content": {"text"}, "tool_grant": {"tool", "args", "roles", "claims", "agent"}, "field_filter": {"tool", "result"}}.get(kind)
            types = {"text": str, "tool": str, "args": dict, "roles": list, "claims": dict, "agent": bool, "result": dict}
            if not shape:
                raise Problem(409, "内置规则的样本是固定的，不能追加")
            if not body.input or set(body.input) - shape or any(not isinstance(v, types[k]) for k, v in body.input.items()) or kind == "content" and not body.input.get("text"):
                raise Problem(422, f"这类规则的样本只能包含：{'、'.join(sorted(shape))}")
            if len(json.dumps(body.input)) > 20_000:
                raise Problem(422, "单条样本不能超过 2 万字符")
            if (c.execute(select(func.count()).select_from(db.samples).where(db.samples.c.rule_id == rule_id)).scalar() or 0) >= 200:
                raise Problem(409, "每条规则最多 200 条样本")
            sid = "my-" + secrets.token_hex(4)
            c.execute(db.samples.insert().values(id=sid, rule_id=rule_id, name=body.name, expect=body.expect, input=body.input, author_name=user["name"], created_at=now_iso()))
            admin_event(store, c, user, "sample.add", rule_id, f"{sid} {body.name}")
        return {"id": sid}

    @app.delete("/api/rules/{rule_id}/samples/{sid}")
    def del_sample(rule_id: str, sid: str, user: dict = Depends(need("rules"))):
        with store.write() as c:
            if c.execute(db.samples.delete().where(db.samples.c.rule_id == rule_id, db.samples.c.id == sid)).rowcount == 0:
                raise Problem(404, "没有这条样本")
            admin_event(store, c, user, "sample.delete", rule_id, sid)
        return {"ok": True}

    @app.post("/api/rules/{rule_id}/versions/{version}/shadow")
    def shadow(rule_id: str, version: int, user: dict = Depends(need("rules"))):
        with store.write() as c:
            service.start_shadow(store, c, rule_id, version, user)
        return {"ok": True}

    @app.get("/api/rules/{rule_id}/versions/{version}/shadow")
    def shadow_stats(rule_id: str, version: int, user: dict = Depends(need("rules", "view", True))):
        with store.read() as c:
            visible(c, user, rule_id, version)
            return service.shadow_stats(c, rule_id, version)

    @app.post("/api/rules/{rule_id}/versions/{version}/submit")
    def submit(rule_id: str, version: int, body: Reason, user: dict = Depends(need("rules"))):
        with store.write() as c:
            return {"change_id": service.submit(store, c, rule_id, version, user, body.reason)}

    @app.post("/api/rules/{rule_id}/versions/{version}/withdraw")
    def withdraw(rule_id: str, version: int, body: Reason, user: dict = Depends(need("rules"))):
        with store.write() as c:
            service.withdraw(store, c, rule_id, version, user, body.reason)
        return {"ok": True}

    @app.get("/api/bench")
    def bench(user: dict = Depends(need("rules", "view", True))):
        """正在走流程的版本。"""
        v = db.rule_versions
        with store.read() as c:
            out, sc = [], within(c, user)
            for r in c.execute(select(v).where(v.c.stage.in_(["draft", "tested", "shadow", "submitted"])).order_by(v.c.created_at.desc())).all():
                if not sc.rule(r.doc):
                    continue
                rep = c.execute(select(db.reports.c.status, db.reports.c.started_at).where(db.reports.c.id == r.report_id)).first()
                out.append({"rule_id": r.rule_id, "version": r.version, "name": r.doc["name"], "stage": r.stage, "source": r.source, "author_name": r.author_name, "created_at": r.created_at, "reason": r.reason,
                            "report": dict(rep._mapping) if rep else None, "shadow": service.shadow_stats(c, r.rule_id, r.version)["total"] if r.shadow_from else None})
            return out

    @app.get("/api/rules/{rule_id}/timeline")
    def timeline(rule_id: str, user: dict = Depends(need("rules", "view", True))):
        with store.read() as c:
            visible(c, user, rule_id)
            return [dict(r._mapping) for r in c.execute(select(db.activations).where(db.activations.c.rule_id == rule_id).order_by(db.activations.c.n.desc()))]

    @app.post("/api/rules/revoke-preview")
    def revoke_preview(body: Window, user: dict = Depends(need("rules"))):
        with store.read() as c:
            return service.revoke_plan(c, body.start, body.end)

    @app.post("/api/rules/revoke")
    def revoke(body: Revoke, user: dict = Depends(need("rules"))):
        """按时间批量撤回：每条规则各记一次打标，全部成功或全部不动。"""
        batch = secrets.token_hex(6)
        with store.write() as c:
            for i in body.items:
                version = i.get("version")
                if not isinstance(i.get("rule_id"), str) or not (version is None or isinstance(version, int)):
                    raise Problem(422, "撤回清单的格式不正确")
                service.rollback(store, c, i["rule_id"], version, user, body.reason, batch)
        return {"batch": batch, "changed": len(body.items)}

    @app.post("/api/rules/{rule_id}/rollback-check")
    def rollback_check(rule_id: str, body: Target, user: dict = Depends(need("rules"))):
        """回退前检查：连带影响，加上用同一套样本对比现在的版本和目标版本。"""
        with store.read() as c:
            out = service.rollback_impact(c, rule_id, body.version)
            now = _sandbox(c, rule_id, out["from"], []) if out["from"] else None
            # 两个版本各自生成的样本不一样，必须拿现在这个版本的整套样本去跑目标版本，才看得出丢了哪些保护
            keys = ("id", "name", "group", "control", "expect", "input")
            then = _sandbox(c, rule_id, body.version, [], [{k: r[k] for k in keys} for r in now["rows"]] if now else []) if body.version else None
        out["regressions"], out["elapsed_ms"] = [], sum(x["elapsed_ms"] for x in (now, then) if x)
        if then:
            compared = then.pop("compared")
            lost = [new for old, new in zip(now["rows"] if now else [], compared, strict=True) if old["ok"] and not new["ok"]]
            same = lambda r: (r["expect"], json.dumps(r["input"], sort_keys=True))  # noqa: E731
            seen = {same(r) for r in compared}
            lost += [r for r in then["rows"] if not r["ok"] and r["control"] and same(r) not in seen]
            out["regressions"] = [{k: r[k] for k in ("id", "name", "expect", "got")} for r in lost]
            with store.write() as c:
                out["report_id"] = service.save_report(store, c, rule_id, body.version, then, user, "rollback", [])
        return out

    @app.post("/api/rules/observe-all")
    def observe_all(body: Reason, user: dict = Depends(need("observe"))):
        with store.write() as c:
            ids = [r.id for r in service.active_rules(c)]
            return {"changed": sum(service.to_observe(store, c, i, user, body.reason) for i in ids)}

    @app.post("/api/rules/{rule_id}/observe")
    def observe(rule_id: str, body: Reason, user: dict = Depends(need("observe"))):
        with store.write() as c:
            return {"changed": service.to_observe(store, c, rule_id, user, body.reason)}

    @app.post("/api/rules/{rule_id}/rollback")
    def rollback(rule_id: str, body: Rollback, user: dict = Depends(need("rules"))):
        with store.write() as c:
            service.rollback(store, c, rule_id, body.version, user, body.reason)
        return {"ok": True}

    @app.get("/api/changes")
    def changes(user: dict = Depends(need("rules", "view", True))):
        with store.read() as c:
            out, sc = [], within(c, user)
            for ch in c.execute(select(db.changes).order_by(db.changes.c.created_at.desc()).limit(200)).all():
                if ch.kind:
                    if sc.all:
                        out.append({**requests.row(c, ch), "approval": approval_api.progress(c, ch.id), "only": sorted(service.chain(c, ch.id) or [])})
                    continue
                new = service.get_version(c, ch.rule_id, ch.version)
                if not sc.rule(new.doc):
                    continue
                old = service.get_version(c, ch.rule_id, new.previous)
                rep = c.execute(select(db.reports).where(db.reports.c.id == new.report_id)).first()
                out.append({**dict(ch._mapping), "rule_name": new.doc["name"], "version_author": new.author, "source": new.source,
                            "report": {"id": rep.id, "status": rep.status, **{k: rep.doc[k] for k in ("hit_rate", "false_rate", "waive", "notes")}, "total": len(rep.doc["rows"])} if rep else None,
                            "shadow": service.shadow_stats(c, ch.rule_id, ch.version)["total"] if new.shadow_from else None, "new": new.doc, "old": old.doc if old else None,
                            "shadow_short": service.shadow_short(c, new) if new.shadow_from else "",
                            "approval": approval_api.progress(c, ch.id), "only": sorted(service.chain(c, ch.id) or [])})
            return out

    @app.post("/api/changes/{change_id}/decision")
    def decide(change_id: str, body: Decision, user: dict = Depends(need("approval"))):
        with store.write() as c:
            service.decide(store, c, change_id, body.approve, user, body.comment)
        return {"ok": True}

    # ---------- 告警 ----------

    @app.get("/api/alerts")
    def list_alerts(status: str = "", user: dict = Depends(need("alerts", "view", True))):
        """没处理完的全部返回，处理过的只返回最近 500 条：不能让新的告警把还没处理的挤出列表。"""
        t, live = db.alerts, ("open", "reviewing")
        with store.read() as c:
            q = select(t).where(*within(c, user).cond(t), *([t.c.status == status] if status else [])).order_by(t.c.last_ts.desc())
            rows = [*c.execute(q.where(t.c.status.in_(live))), *c.execute(q.where(t.c.status.not_in(live)).limit(500))]
            rows.sort(key=lambda r: r.last_ts, reverse=True)
            return [{**dict(r._mapping), "history": service.history(c, r.signature) if r.status in live else None} for r in rows]

    def my_alert(c, user: dict, alert_id: str):
        sc = within(c, user)
        if not sc.all and not c.execute(select(db.alerts.c.id).where(db.alerts.c.id == alert_id, *sc.cond(db.alerts))).first():
            raise Problem(404, "没有这条告警")

    @app.post("/api/alerts/handle")
    def handle_alerts(body: Handle, user: dict = Depends(need("alerts", scoped=True))):
        """一键采纳建议，或改成别的处理。可以批量；任何一条不允许就整批不动。"""
        with store.write() as c:
            for i in body.ids:
                my_alert(c, user, i)
                row = c.execute(select(db.alerts.c.suggestion).where(db.alerts.c.id == i)).first()
                service.handle_alert(store, c, i, body.handling or (row.suggestion if row else ""), user, body.note, SECADMIN in user["roles"])
        return {"handled": len(body.ids)}

    @app.post("/api/alerts/{alert_id}/rule")
    def alert_rule(alert_id: str, body: dict, user: dict = Depends(need("alerts", scoped=True))):
        handling = body.get("handling")
        if handling not in service.HANDLING:
            raise Problem(422, "处理方式不正确")
        if not user["access"].modules["suggest"]:
            raise HTTPException(403, "这个模块没有开通")
        with store.write() as c:
            my_alert(c, user, alert_id)
            return service.draft_from_alert(store, c, alert_id, handling, user)

    @app.patch("/api/alerts/{alert_id}")
    def patch_alert(alert_id: str, body: AlertPatch, user: dict = Depends(need("alerts", scoped=True))):
        with store.write() as c:
            my_alert(c, user, alert_id)
            if c.execute(select(db.alerts.c.risk).where(db.alerts.c.id == alert_id)).scalar() == "high" and SECADMIN not in user["roles"]:
                raise Problem(403, "高风险告警由安全管理员处理")
            if c.execute(update(db.alerts).where(db.alerts.c.id == alert_id).values(status=body.status, note=body.note, handled_by=user["name"])).rowcount == 0:
                raise Problem(404, "没有这条告警")
            admin_event(store, c, user, "alert.handle", alert_id, f"{body.status} {body.note}".strip())
        return {"ok": True}

    # ---------- 审计 ----------

    def _filters(start: str, end: str, **eq):
        e = db.events
        cond = [e.c[k] == v for k, v in eq.items() if v]
        if start:
            cond.append(e.c.ts >= start)
        if end:
            cond.append(e.c.ts < end)
        return cond

    def _order(start: str, end: str) -> tuple:
        """筛选了时间就按时间排，否则按写入顺序。混着来的话，查几天前的一小时要从最新的一条往回翻几千万条。"""
        e = db.events
        return (e.c.ts.desc(), e.c.seq.desc()) if start or end else (e.c.seq.desc(),)

    def hidden(user: dict) -> list[str]:
        """这个人不能看的记录类型。"""
        see = user["access"].scope
        return [t for t, fn in (("admin", "adminlog"), ("unmask", "unmask")) if see(fn, "view") is not None]

    @app.get("/api/events")
    def list_events(
        event_type: str = "", trace_id: str = "", app_id: str = "", agent_id: str = "", user_id: str = "", server: str = "", tool: str = "",
        checkpoint: str = "", decision: str = "", effect: str = "", rule_id: str = "", start: str = "", end: str = "",
        before: int = 0, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200), user: dict = Depends(need("audit", "view", True))):
        cond = _filters(start, end, event_type=event_type, trace_id=trace_id, app_id=app_id, agent_id=agent_id, user_id=user_id, server=server, tool=tool,
                        checkpoint=checkpoint, decision=decision, effect=effect, rule_id=rule_id)
        hide = hidden(user)
        if event_type in hide:
            raise HTTPException(403, "只有审计管理员能查看管理员操作记录" if event_type == "admin" else "你的角色不能查看双人授权的记录")
        cond.append(db.events.c.event_type.not_in(hide))
        with store.read() as c:
            cond += within(c, user).cond(db.events)
            # 只数到一万条：几百万条里数个总数要好几秒，翻页也翻不到那么后面
            total = c.execute(select(func.count()).select_from(select(db.events.c.seq).where(*cond).limit(MAX_COUNT + 1).subquery())).scalar()
            if before:
                cond.append(db.events.c.seq < before)
            else:
                before = (c.execute(select(func.max(db.events.c.seq))).scalar() or 0) + 1
            rows = c.execute(select(db.events.c.seq, db.events.c.payload).where(*cond).order_by(*_order(start, end)).offset(offset).limit(limit)).all()
        return {"total": min(total, MAX_COUNT), "more": total > MAX_COUNT, "before": before, "items": [{"seq": r.seq, **json.loads(r.payload)} for r in rows]}

    @app.get("/api/events.csv")
    def events_csv(
        trace_id: str = "", app_id: str = "", agent_id: str = "", user_id: str = "", server: str = "", tool: str = "", checkpoint: str = "",
        decision: str = "", effect: str = "", start: str = "", end: str = "", user: dict = Depends(need("export", scoped=True))):
        cond = _filters(start, end, trace_id=trace_id, app_id=app_id, agent_id=agent_id, user_id=user_id, server=server, tool=tool, checkpoint=checkpoint, decision=decision, effect=effect)
        cols = ["ts", "trace_id", "checkpoint", "app_id", "agent_id", "user_name", "department", "identity_path", "server", "tool", "decision", "effect", "mode",
                "rule_name", "args_summary", "excerpt", "content_hash", "detail"]
        with store.read() as c:
            cond += within(c, user).cond(db.events)
            rows = [json.loads(x) for x in c.execute(select(db.events.c.payload).where(db.events.c.event_type.not_in(["admin", "unmask"]), *cond).order_by(*_order(start, end)).limit(50_000)).scalars()]
        with store.write() as c:
            admin_event(store, c, user, "export", "events", f"导出审计记录 {len(rows)} 行（已脱敏）")
        return _csv(["时间(UTC)", "链路编号", "检查点", "应用", "Agent", "用户", "部门", "身份路径", "MCP 服务", "工具", "判定", "实际结果", "模式", "规则", "参数摘要", "片段", "原文哈希", "说明"],
                    [[r.get(k) for k in cols] for r in rows], "audit.csv")

    @app.get("/api/traces/{trace_id}")
    def trace(trace_id: str, user: dict = Depends(need("audit", "view", True))):
        with store.read() as c:
            return [{"seq": r.seq, **json.loads(r.payload)} for r in c.execute(
                select(db.events.c.seq, db.events.c.payload).where(db.events.c.trace_id == trace_id, db.events.c.event_type.not_in(hidden(user)), *within(c, user).cond(db.events)).order_by(db.events.c.ts, db.events.c.seq).limit(500))]

    @app.get("/api/audit/verify")
    def verify(start: bool = True, user: dict = Depends(need("export"))):
        """记录不多时当场校验完；多的时候在后台分段做，页面隔几秒带 start=false 来看一次进度和结果。"""
        with store.read() as c:
            if int(store.get_kv(c, "chain_count", "0")) <= VERIFY_NOW:
                return store.verify_chain(c)
            last = store.last_verify(c)
        # 5 分钟没有进展，说明做校验的那个实例停了，接着重来
        stuck = last.get("running") and last.get("updated_at", "") < (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
        if stuck or not last.get("running") and (start or not last):
            now = db.now_iso()
            last = {"running": True, "checked": 0, "started_at": now, "updated_at": now}
            store._save_verify(last)  # 先记下来，下一次来问时不会拿到上一轮的结果
            threading.Thread(target=store.verify_in_parts, daemon=True, name="verify").start()
        return last

    # ---------- 操作确认：任何登录用户都能处理自己的 ----------

    @app.get("/api/confirmations/mine")
    def mine(user: dict = Depends(person)):
        with store.read() as c:
            late = service.has_expired(c)
        if late:
            with store.write() as c:
                service.expire_confirmations(store, c)
        with store.read() as c:
            cols = [x for x in db.confirmations.c if x.name not in ("token_hash", "args_hash")]
            return [dict(r._mapping) for r in c.execute(select(*cols).where(db.confirmations.c.user_id == user["id"]).order_by(db.confirmations.c.created_at.desc()).limit(50))]

    @app.post("/api/confirmations/{cid}/decision")
    def decide_confirmation(cid: str, body: Decision, user: dict = Depends(person)):
        with store.write() as c:
            return service.decide_confirmation(store, c, cid, body.approve, user["id"])

    # ---------- 数据面接口 ----------

    beats: dict[str, tuple] = {}

    @app.get("/internal/bundle", dependencies=[Depends(internal)])
    def get_bundle(revision: int = -1, component: str = ""):
        now, key = time.monotonic(), component[:32]
        # 网关每几秒来问一次。心跳隔 15 秒记一次就够，其余时候只读，不占写锁
        if not key or now - beats.get(key, (float("-inf"), None))[0] < 15 and beats[key][1] == revision:
            with store.read() as c:
                if int(store.get_kv(c, "revision", "0")) == revision:
                    return Response(status_code=204)
        beats[key] = (now, revision)
        with store.write() as c:
            if component and c.execute(update(db.heartbeats).where(db.heartbeats.c.component == component[:32]).values(ts=now_iso(), revision=revision)).rowcount == 0:
                c.execute(db.heartbeats.insert().values(component=component[:32], ts=now_iso(), revision=revision))
            if int(store.get_kv(c, "revision", "0")) == revision:
                return Response(status_code=204)
            out = service.bundle(store, c)
            if key == "mcp-gateway":
                out.signing = signing.shared(c)
            return out

    if settings.tenant == MAIN:
        @app.get("/internal/tenants", dependencies=[Depends(internal)])
        def list_tenants():
            with store.read() as c:
                return [{k: d.get(k) for k in ("id", "name", "status", "issuers")} for d in db.all_docs(c, db.tenants)]

    @app.post("/internal/events", dependencies=[Depends(internal)])
    def post_events(batch: list[dict]):
        with metrics.INGEST_SECONDS.time():
            n = service.ingest(store, batch)
        metrics.INGESTED.labels(settings.tenant).inc(n)
        return {"accepted": n}

    @app.post("/internal/sts-keys", dependencies=[Depends(internal)])
    def sts_key(jwk: dict):
        # 只收公钥
        if jwk.get("kty") != "EC" or "d" in jwk or not isinstance(jwk.get("kid"), str) or len(jwk["kid"]) > 64:
            raise Problem(422, "公钥格式不正确")
        publish_key(jwk)
        return {"ok": True}

    @app.post("/internal/taints", dependencies=[Depends(internal)])
    def post_taint(body: TaintIn):
        with store.write() as c:
            tasks.taint(c, body.id, body.seconds, body.server)
        return {"ok": True}

    @app.get("/internal/taints/{key}", dependencies=[Depends(internal)])
    def get_taint(key: str):
        with store.read() as c:
            return {"server": tasks.tainted(c, key)}

    @app.post("/internal/confirmations", dependencies=[Depends(internal)])
    def post_confirmation(req: dict):
        with store.write() as c:
            return service.create_confirmation(store, c, req)

    @app.post("/internal/confirmations/{cid}/redeem", dependencies=[Depends(internal)])
    def redeem(cid: str, req: dict):
        with store.write() as c:
            ok = service.redeem(store, c, cid, req)
        return JSONResponse({"ok": ok}, 200 if ok else 403)

    # ---------- 控制台 ----------

    root = Path(settings.console_dir).resolve() if settings.console_dir else None
    if root and (root / "index.html").exists():
        @app.get("/{path:path}")
        def console(path: str, request: Request):
            if path.startswith(("api/", "internal/", "im/")):
                raise HTTPException(404, "没有这个接口")
            f = (root / path).resolve()
            headers = {"x-frame-options": "DENY", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
                       "content-security-policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"}
            return FileResponse(f if f.is_file() and f.is_relative_to(root) else root / "index.html", headers=headers)

    return app
