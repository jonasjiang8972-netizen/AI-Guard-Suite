"""身份与令牌的接口：非人身份、长期凭据、散落密钥、吊销、凭据产品，以及身份系统推送员工状态用的 SCIM。"""
import hmac

from fastapi import Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from .. import netcheck
from ..credentials import parse_ref
from ..policy.models import Connector
from ..tenancy import MAIN, env_prefix
from . import db, nhi, signing
from .service import Problem, admin_event

MAX_IMPORT = 8 * 1024 * 1024


class Reason(BaseModel):
    reason: str = Field(min_length=2, max_length=500)


class RevokeIn(Reason):
    kind: str = Field(pattern="^(user|agent)$")
    id: str = Field(min_length=1, max_length=160)


class Recycled(BaseModel):
    reuse: bool = False
    note: str = Field("", max_length=500)


class Finding(BaseModel):
    """扫描结果只能有指纹和位置。多出任何字段都拒收，防止把密钥原文传上来。"""

    model_config = ConfigDict(extra="forbid")
    fingerprint: str = Field(pattern="^[0-9a-f]{20}$")
    category: str = Field(pattern=r"^secret\.[a-z_]+$")
    path: str = Field(max_length=500)
    line: int = Field(ge=1)


class FoundServer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(max_length=160)
    path: str = Field(max_length=500)
    target: str = Field(max_length=300)
    plain_secret: bool = False


class ScanReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str = Field(min_length=1, max_length=160)
    scanned_files: int = 0
    secrets: list[Finding] = Field([], max_length=20_000)
    mcp_servers: list[FoundServer] = Field([], max_length=2_000)


def register(app, store, settings, need, credentials, reload_connectors, check_credential, to_csv):
    def recycling(user: dict):
        if not user["access"].modules["recycle"]:
            raise HTTPException(403, "这个模块没有开通")

    @app.get("/api/identity")
    def identity(user: dict = Depends(need("identity", "view"))):
        with store.read() as c:
            return {"agents": nhi.agents_view(c, settings.orphan_days), "credentials": nhi.credential_list(c), "secrets": nhi.secret_list(c), "users": nhi.delegations(c),
                    "connectors": db.all_docs(c, db.connectors), "orphan_days": settings.orphan_days, "signing": [{k: x[k] for k in ("kid", "active_at")} for x in signing.shared(c)], "rotate_days": settings.sts_rotate_days, "scim": bool(settings.scim_token),
                    "directory": c.execute(select(func.count()).select_from(db.users).where(db.users.c.deleted.is_(False))).scalar()}

    @app.get("/api/identity/impact")
    def impact(kind: str, id: str, user: dict = Depends(need("revoke"))):
        with store.read() as c:
            return nhi.impact(c, kind, id)

    @app.post("/api/identity/revoke")
    def revoke(body: RevokeIn, user: dict = Depends(need("revoke"))):
        with store.write() as c:
            return nhi.revoke(store, c, body.kind, body.id, user, body.reason)

    @app.post("/api/identity/import/{source}")
    async def import_identities(source: str, request: Request, user: dict = Depends(need("identity"))):
        raw = await request.body()
        if len(raw) > MAX_IMPORT:
            raise Problem(413, "文件超过 8 MB，请拆开导入")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as e:
            raise Problem(422, "文件要用 UTF-8 编码") from e
        with store.write() as c:
            return nhi.import_identities(store, c, source, text, user)

    # ---------- 散落密钥 ----------

    @app.get("/api/secrets/scan-key")
    def scan_key(user: dict = Depends(need("identity"))):
        with store.write() as c:
            admin_event(store, c, user, "secrets.scan-key", "", "查看扫描密钥")
        return {"key": nhi.scan_key(store)}

    @app.post("/api/secrets/import")
    def import_scan(body: ScanReport, user: dict = Depends(need("identity"))):
        with store.write() as c:
            return nhi.import_scan(store, c, body.model_dump(), user)

    @app.patch("/api/secrets/{sid}")
    def patch_secret(sid: str, body: dict, user: dict = Depends(need("identity"))):
        with store.write() as c:
            nhi.handle_secret(store, c, sid, body, user)
        return {"ok": True}

    @app.get("/api/credentials.csv")
    def credentials_csv(user: dict = Depends(need("identity", "view"))):
        state = {"active": "使用中", "recycling": "待回收", "recycled": "已回收"}
        with store.write() as c:
            rows = [["长期凭据", x["name"], nhi.KINDS.get(x["kind"], ""), x["owner"], x["ref"], state[x["status"]], x["due_text"], x["expires_at"], x["rotated_at"]] for x in nhi.credential_list(c)]
            rows += [["散落密钥", x["fingerprint"], x["category"], x["owner"], f"{x['source']} {x['path']}:{x['line']}", nhi.DISPOSE.get(x["status"], "待处理"), x["note"], "", ""] for x in nhi.secret_list(c)]
            admin_event(store, c, user, "export", "credentials", f"导出凭据清单 {len(rows)} 行（不含值）")
        return to_csv(["类别", "名称或指纹", "类型", "负责人", "引用或位置", "状态", "说明", "到期", "上次轮换"], rows, "credentials.csv")

    # ---------- 长期凭据 ----------

    @app.post("/api/credentials")
    def create_credential(body: dict, user: dict = Depends(need("identity"))):
        with store.write() as c:
            return {"id": nhi.save_credential(store, c, None, body, user)}

    @app.put("/api/credentials/{cid}")
    def update_credential(cid: str, body: dict, user: dict = Depends(need("identity"))):
        with store.write() as c:
            nhi.save_credential(store, c, cid, body, user)
        return {"ok": True}

    @app.post("/api/credentials/{cid}/check")
    async def check(cid: str, user: dict = Depends(need("identity"))):
        await check_credential(cid)
        with store.read() as c:
            row = nhi.need_credential(c, cid)
            return {"check_result": row.check_result, "verified": row.verified}

    @app.post("/api/credentials/{cid}/recycle")
    async def recycle(cid: str, body: Reason, user: dict = Depends(need("revoke"))):
        recycling(user)
        # 先记下旧值的指纹，之后才分得清有没有换过
        with store.read() as c:
            fresh = nhi.need_credential(c, cid).fingerprint
        if not fresh:
            await check_credential(cid)
        with store.write() as c:
            nhi.recycle(store, c, cid, user, body.reason)
        return {"ok": True}

    @app.post("/api/credentials/{cid}/confirm")
    def confirm(cid: str, body: Recycled, user: dict = Depends(need("revoke"))):
        recycling(user)
        with store.write() as c:
            nhi.confirm_recycled(store, c, cid, user, body.reuse, body.note)
        return {"ok": True}

    @app.post("/api/identity/signing-key")
    def replace_signing_key(body: Reason, user: dict = Depends(need("revoke"))):
        """怀疑子令牌的签名私钥泄露时用。平时按期自动轮换。"""
        with store.write() as c:
            signing.replace_now(store, c, user, body.reason)
        return {"ok": True}

    # ---------- 凭据产品 ----------

    @app.put("/api/connectors/{cid}")
    def put_connector(cid: str, body: dict, user: dict = Depends(need("revoke"))):
        doc = Connector(**{**body, "id": cid})
        with store.write() as c:
            old = db.get_doc(c, db.connectors, cid)
            mine = env_prefix("AIGS_VAULT", store.tenant)
            used = [doc.token_env] if doc.auth == "token" else [doc.role_id_env, doc.secret_id_env]
            if store.tenant != MAIN and not all(x.startswith(mine) for x in used):
                raise Problem(422, f"这个租户的登录凭据要放在 {mine} 开头的环境变量里，不能用集团的")
            if (not old or old.get("address") != doc.address) and (why := netcheck.problem(doc.address, True)):
                raise Problem(422, why)
            db.put_doc(c, db.connectors, cid, doc.model_dump())
            store.bump(c)
            admin_event(store, c, user, "connector.save", cid, f"{doc.address}，认证方式 {doc.auth}，路径前缀 {doc.prefix or '（无）'}")
        reload_connectors()
        return {"ok": True}

    @app.delete("/api/connectors/{cid}")
    def delete_connector(cid: str, user: dict = Depends(need("revoke"))):
        with store.write() as c:
            used = [r for r in c.execute(select(db.credentials.c.ref).where(db.credentials.c.status != "recycled")).scalars() if r.startswith("vault:") and parse_ref(r)[1] == cid]
            if used:
                raise Problem(409, f"还有 {len(used)} 条凭据在用这个连接器")
            if c.execute(db.connectors.delete().where(db.connectors.c.id == cid)).rowcount == 0:
                raise Problem(404, "没有这个连接器")
            store.bump(c)
            admin_event(store, c, user, "connector.delete", cid)
        reload_connectors()
        return {"ok": True}

    @app.post("/api/connectors/{cid}/test")
    async def test_connector(cid: str, user: dict = Depends(need("identity"))):
        client = credentials.clients.get(cid)
        if not client:
            raise Problem(404, "没有这个连接器")
        problem = await client.check()
        return {"ok": not problem, "detail": problem or "连接正常"}

    # ---------- SCIM 2.0：身份系统推送员工状态 ----------

    if not settings.scim_token:
        return
    SCIM = "application/scim+json"

    def scim_auth(authorization: str = Header("")):
        if not hmac.compare_digest(authorization.encode(), f"Bearer {settings.scim_token}".encode()):
            raise HTTPException(401, "SCIM 令牌不正确")

    def reply(body, status: int = 200):
        return JSONResponse(body, status, media_type=SCIM)

    def problem(e: Problem):
        return reply({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "detail": str(e), "status": str(e.status), **({"scimType": "uniqueness"} if e.status == 409 else {})}, e.status)

    async def write(request: Request, fn, status: int = 200):
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return problem(Problem(400, "请求体不是合法的 JSON"))
        try:
            with store.write() as c:
                return reply(nhi.scim_out(fn(c, body)), status)
        except Problem as e:
            return problem(e)

    @app.get("/scim/v2/ServiceProviderConfig", dependencies=[Depends(scim_auth)])
    def scim_config():
        no = {"supported": False}
        return reply({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"], "patch": {"supported": True}, "bulk": {**no, "maxOperations": 0, "maxPayloadSize": 0},
                      "filter": {"supported": True, "maxResults": 200}, "changePassword": no, "sort": no, "etag": no,
                      "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer", "description": "固定令牌"}]})

    @app.get("/scim/v2/Users", dependencies=[Depends(scim_auth)])
    def scim_users(filter: str = "", startIndex: int = 1, count: int = 100):
        import re
        t = db.users
        q = select(t).where(t.c.deleted.is_(False))
        if filter:
            m = re.fullmatch(r'\s*(userName|externalId)\s+eq\s+"([^"]*)"\s*', filter, re.I)
            if not m:
                return problem(Problem(400, "只支持按 userName 或 externalId 精确查找"))
            q = q.where(func.lower(t.c.user_name if m.group(1).lower() == "username" else t.c.external_id) == m.group(2).lower())
        start = max(startIndex, 1)
        with store.read() as c:
            total = c.execute(select(func.count()).select_from(q.subquery())).scalar()
            rows = c.execute(q.order_by(t.c.id).offset(start - 1).limit(min(max(count, 0), 200))).all()
        return reply({"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "totalResults": total, "startIndex": start, "itemsPerPage": len(rows), "Resources": [nhi.scim_out(r) for r in rows]})

    @app.post("/scim/v2/Users", dependencies=[Depends(scim_auth)])
    async def scim_create(request: Request):
        return await write(request, lambda c, b: nhi.scim_save(store, c, None, b), 201)

    @app.get("/scim/v2/Users/{uid}", dependencies=[Depends(scim_auth)])
    def scim_get(uid: str):
        with store.read() as c:
            row = c.execute(select(db.users).where(db.users.c.id == uid, db.users.c.deleted.is_(False))).first()
        return reply(nhi.scim_out(row)) if row else problem(Problem(404, "没有这个用户"))

    @app.put("/scim/v2/Users/{uid}", dependencies=[Depends(scim_auth)])
    async def scim_put(uid: str, request: Request):
        return await write(request, lambda c, b: nhi.scim_save(store, c, uid, b))

    @app.patch("/scim/v2/Users/{uid}", dependencies=[Depends(scim_auth)])
    async def scim_patch(uid: str, request: Request):
        return await write(request, lambda c, b: nhi.scim_patch(store, c, uid, b))

    @app.delete("/scim/v2/Users/{uid}", dependencies=[Depends(scim_auth)])
    def scim_delete(uid: str):
        try:
            with store.write() as c:
                nhi.scim_delete(store, c, uid)
        except Problem as e:
            return problem(e)
        return Response(status_code=204)
