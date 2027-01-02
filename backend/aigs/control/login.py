"""控制台登录（FR-37）：客户身份系统的授权码流程加 PKCE，会话放在服务端，浏览器只拿一个 HttpOnly 的 Cookie。

页面脚本读不到令牌，也读不到会话编号；库里只存会话编号的哈希，拿到数据库也登不进来。
"""
import base64
import hashlib
import json
import logging
import re
import secrets
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, insert, select, update

from .. import netcheck
from ..common import now_iso, sha256
from ..identity import ALGORITHMS, IdentityError, _iat, is_agent_token
from ..originals import seal, unseal
from . import db, imlogin, nhi

log = logging.getLogger("aigs.login")
# 页面自己发的请求都带这个头，别的网站带不了（没有开放跨域）。值为 poll 表示定时刷新，不算人在操作
MARK = "x-aigs-console"
ATTEMPT_SECONDS = 600
NEXT = re.compile(r"^[A-Za-z0-9/_\-.%]{0,300}$")
# 会话里只留判断身份要用的字段
KEEP = ("iss", "sub", "raw_sub", "base_sub", "roles_note", "amr", "acr", "oid", "name", "preferred_username", "upn", "email", "department")
ERRORS = {"denied": "身份系统没有允许这次登录", "expired": "登录超时或已经用过，请重新登录", "failed": "和身份系统的对接出错，请联系管理员", "tenant": "你的账号不属于这个租户", "barred": "你的账号已被禁用，或授权已被吊销"}


class _Failed(Exception):
    def __init__(self, code: str, why: str):
        self.code, self.why = code, why
        super().__init__(why)


class TokenIn(BaseModel):
    token: str = Field(min_length=20, max_length=20_000)


class Box:
    def __init__(self, raw: str):
        self.__dict__.update(json.loads(base64.urlsafe_b64decode(raw)))


def later(**kw) -> str:
    return (datetime.now(UTC) + timedelta(**kw)).isoformat(timespec="milliseconds")


class Login:
    def __init__(self, store, settings, verifier, transport=None):
        self.store, self.settings, self.verifier = store, settings, verifier
        self.transport = transport
        self.im, self._im_roles = imlogin.build(settings), imlogin.roles(settings)
        if self.im:
            verifier.login_issuer = self.im.issuer
        self.secure = settings.console_url.startswith("https://")
        # __Host- 前缀：只能由本站通过 HTTPS 设置，子域名上的页面盖不掉
        name = f"aigs-{settings.tenant}"
        self.cookie, self.attempt = (f"__Host-{name}", f"__Host-{name}-login") if self.secure else (name, f"{name}-login")
        self._meta: tuple[float, str, dict] = (float("-inf"), "", {})

    @property
    def enabled(self) -> bool:
        """租户有自己的身份系统时，集团的登录客户端对它没用，要单独配置。"""
        if self.im:
            return True
        own = bool((self.verifier.tenant or {}).get("issuers"))
        return bool(self.settings.oidc_client_id and self.settings.console_url and self.verifier.primary and (self.settings.own_client or not own))

    def _http(self):
        return httpx.AsyncClient(timeout=8, transport=self.transport)

    # ---------- 会话 ----------

    def create(self, user_agent: str, claims: dict, iat: int, until: str) -> str:
        sid = secrets.token_urlsafe(32)
        keep = {k: claims[k] for k in (*KEEP, self.verifier.roles_claim, self.verifier.tenant_claim) if claims.get(k)}
        name = str(claims.get("name") or claims["sub"])
        with self.store.write() as c:
            c.execute(insert(db.sessions).values(id=sha256(sid), user_id=str(claims["sub"]), claims={**keep, "iat": iat}, created_at=now_iso(), seen_at=now_iso(), expires_at=until, agent=user_agent[:200]))
            nhi.identity_event(self.store, c, "console.login", str(claims["sub"]), "登录控制台", {"id": str(claims["sub"]), "name": name})
        return sid

    def find(self, request: Request) -> dict | None:
        """返回会话里的身份字段。没有会话、过期或闲置太久，返回空。"""
        sid = request.cookies.get(self.cookie, "")
        if not sid:
            return None
        mark = request.headers.get(MARK, "")
        if not mark:
            raise HTTPException(403, "请求不是从控制台页面发出的")
        t, key = db.sessions, sha256(sid)
        with self.store.read() as c:
            row = c.execute(select(t).where(t.c.id == key)).first()
        if not row or row.expires_at <= now_iso() or row.seen_at <= later(minutes=-self.settings.session_idle_minutes):
            return None
        if mark != "poll" and row.seen_at <= later(seconds=-60):
            with self.store.write() as c:
                c.execute(update(t).where(t.c.id == key).values(seen_at=now_iso()))
        return row.claims

    def end(self, request: Request) -> bool:
        t, sid = db.sessions, request.cookies.get(self.cookie, "")
        with self.store.write() as c:
            row = c.execute(select(t).where(t.c.id == sha256(sid))).first() if sid else None
            if row:
                c.execute(delete(t).where(t.c.id == row.id))
                nhi.identity_event(self.store, c, "console.logout", row.user_id, "退出控制台", {"id": row.user_id, "name": row.claims.get("name") or row.user_id})
        return bool(row)

    def purge(self, c):
        c.execute(delete(db.sessions).where((db.sessions.c.expires_at <= now_iso()) | (db.sessions.c.seen_at <= later(minutes=-self.settings.session_idle_minutes))))

    def set_cookie(self, response, name: str, value: str, seconds: int | None):
        # Lax：从身份系统跳回来、从 IM 卡片点进来时也要带上。写操作另有请求头把关
        response.set_cookie(name, value, max_age=seconds, path="/", httponly=True, secure=self.secure, samesite="lax")

    # ---------- 身份系统 ----------

    async def meta(self) -> dict:
        issuer = self.verifier.primary
        at, of, meta = self._meta
        if of == issuer and time.monotonic() - at < 3600:
            return meta
        url = self.settings.oidc_discovery_url or issuer.rstrip("/") + "/.well-known/openid-configuration"
        try:
            async with self._http() as h:
                meta = (await h.get(url)).raise_for_status().json()
        except (httpx.HTTPError, ValueError) as e:
            raise _Failed("failed", f"读不到身份系统的配置：{type(e).__name__}") from e
        if meta.get("issuer") != issuer:
            raise _Failed("failed", "身份系统配置里的签发方和信任清单不一致")
        for k in ("authorization_endpoint", "token_endpoint"):
            if why := netcheck.problem(str(meta.get(k) or ""), True):
                raise _Failed("failed", f"{k} 不能用：{why}")
        if "S256" not in (meta.get("code_challenge_methods_supported") or ["S256"]):
            raise _Failed("failed", "身份系统不支持 PKCE（S256）")
        self._meta = (time.monotonic(), issuer, meta)
        return meta

    @property
    def callback(self) -> str:
        return f"{self.settings.console_url}/api/auth/callback"

    async def start(self, next_: str, hint: str) -> RedirectResponse:
        meta = None if self.im else await self.meta()
        a = {"state": secrets.token_urlsafe(24), "nonce": secrets.token_urlsafe(24), "verifier": secrets.token_urlsafe(48), "next": next_ if NEXT.match(next_) else "", "until": time.time() + ATTEMPT_SECONDS}
        challenge = base64.urlsafe_b64encode(hashlib.sha256(a["verifier"].encode()).digest()).rstrip(b"=").decode()
        query = {"response_type": "code", "client_id": self.settings.oidc_client_id, "redirect_uri": self.callback, "scope": self.settings.oidc_scopes,
                 "state": a["state"], "nonce": a["nonce"], "code_challenge": challenge, "code_challenge_method": "S256", **({"login_hint": hint} if hint else {})}
        if self.im:
            to = self.im.authorize(self.callback, a["state"], challenge)
        else:
            url = meta["authorization_endpoint"]
            to = f"{url}{'&' if '?' in url else '?'}{urlencode(query)}"
        r = RedirectResponse(to, 302, {"cache-control": "no-store"})
        box = seal(self._key, json.dumps(a), self.attempt)
        self.set_cookie(r, self.attempt, base64.urlsafe_b64encode(json.dumps(box).encode()).decode(), ATTEMPT_SECONDS)
        return r

    @property
    def _key(self) -> str:
        return sha256(f"login|{self.store.hash_key}")

    def _attempt(self, request: Request) -> dict:
        """登录开始时存在这个浏览器里的内容。别的浏览器拿着同样的回调地址没有用。"""
        try:
            a = json.loads(unseal(self._key, Box(request.cookies.get(self.attempt, "")), self.attempt))
        except (ValueError, AttributeError, TypeError) as e:
            raise _Failed("expired", "没有对应的登录请求") from e
        if a["until"] < time.time() or not secrets.compare_digest(a["state"].encode(), request.query_params.get("state", "").encode()):
            raise _Failed("expired", "登录请求过期或对不上")
        return a

    async def finish(self, request: Request) -> tuple[dict, str]:
        a, q = self._attempt(request), request.query_params
        if q.get("error"):
            raise _Failed("denied", f"身份系统返回 {q['error'][:60]!r}")
        if self.im:
            return await self._from_im(a, q), a["next"]
        # 有的身份系统会把签发方带回来，用来防止回调被调包到另一个身份系统
        if q.get("iss") and q["iss"] != self.verifier.primary:
            raise _Failed("failed", "回调里的签发方不对")
        meta = await self.meta()
        form = {"grant_type": "authorization_code", "code": q.get("code", ""), "redirect_uri": self.callback, "client_id": self.settings.oidc_client_id, "code_verifier": a["verifier"]}
        secret, auth = self.settings.oidc_client_secret, None
        if secret:
            if "client_secret_basic" in (meta.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]):
                auth = (self.settings.oidc_client_id, secret)
            else:
                form["client_secret"] = secret
        try:
            async with self._http() as h:
                r = await h.post(meta["token_endpoint"], data=form, auth=auth, headers={"accept": "application/json"})
                tokens = r.raise_for_status().json()
        except httpx.HTTPStatusError as e:
            raise _Failed("failed", f"换取令牌失败：{e.response.status_code}") from e
        except (httpx.HTTPError, ValueError) as e:
            raise _Failed("failed", f"换取令牌失败：{type(e).__name__}") from e
        claims = await self._claims(tokens, a["nonce"])
        if is_agent_token({k: v for k, v in claims.items() if k != "azp"}):
            raise _Failed("denied", "这是客户端身份，不是员工")
        # 从现在起算：吊销之后重新登录才有效，不受两边时钟误差影响
        return {**claims, "iat": int(time.time())}, a["next"]

    async def _from_im(self, a: dict, q) -> dict:
        try:
            async with self._http() as h:
                got = await self.im.claims(h, q.get(self.im.code_param) or q.get("code") or "", self.callback, a["verifier"])
        except imlogin.IMLoginError as e:
            raise _Failed(e.code, str(e)) from e
        v = self.verifier
        return {**got, v.tenant_claim: self.settings.tenant, v.roles_claim: self._im_roles.get(got["sub"], []), "iat": int(time.time())}

    async def _claims(self, tokens: dict, nonce: str) -> dict:
        raw, issuer = str(tokens.get("id_token") or ""), self.verifier.primary
        try:
            header = jwt.get_unverified_header(raw)
            if header.get("alg") not in ALGORITHMS:
                raise _Failed("failed", "身份令牌的签名算法不允许")
            key = await self.verifier._key(issuer, header.get("kid", ""))
            claims = jwt.decode(raw, key, algorithms=ALGORITHMS, audience=self.settings.oidc_client_id, issuer=issuer, leeway=60, options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]})
        except (jwt.PyJWTError, IdentityError) as e:
            raise _Failed("failed", f"身份令牌校验未通过：{e}") from e
        if not secrets.compare_digest(str(claims["nonce"]).encode(), nonce.encode()) or claims.get("azp", self.settings.oidc_client_id) != self.settings.oidc_client_id:
            raise _Failed("failed", "身份令牌不是为这次登录签发的")
        v = self.verifier
        try:
            claims = v.place(claims, issuer)
        except IdentityError as e:
            raise _Failed("failed", str(e)) from e
        if not claims.get(v.roles_claim) or not claims.get(v.tenant_claim):
            # 有的身份系统只把角色放在访问令牌里。同一个人的才能补
            try:
                more = await v.verify(str(tokens.get("access_token") or ""))
                if more["sub"] == claims["sub"] and not is_agent_token(more):
                    claims = {**{k: more[k] for k in (v.roles_claim, v.tenant_claim) if more.get(k)}, **{k: x for k, x in claims.items() if x}}
            except IdentityError:
                pass
        return claims


def register(app, login: Login, admit, sync):
    """admit(claims)：这个人能不能进这个租户，返回（代码, 原因）。sync()：更新吊销名单和租户的签发方。"""
    s = login.settings

    def back(path: str) -> str:
        return f"{s.console_url}/{path}"

    @app.get("/api/auth/login")
    async def begin(next: str = "", login_hint: str = ""):
        sync()
        if not login.enabled:
            raise HTTPException(404, "没有配置统一登录")
        try:
            return await login.start(next, login_hint[:200])
        except _Failed as e:
            log.warning("登录没有开始：%s", e.why)
            return RedirectResponse(back(f"?login={e.code}"), 302)

    @app.get("/api/auth/callback")
    async def callback(request: Request):
        sync()
        try:
            if not login.enabled:
                raise _Failed("failed", "没有配置统一登录")
            claims, next_ = await login.finish(request)
            code, why = admit(claims)
            if code:
                raise _Failed(code, f"{claims['sub']}：{why}")
            sid = login.create(request.headers.get("user-agent", ""), claims, claims["iat"], later(hours=s.session_hours))
        except _Failed as e:
            log.warning("登录失败：%s", e.why)
            r = RedirectResponse(back(f"?login={e.code}"), 302, {"cache-control": "no-store"})
        else:
            r = RedirectResponse(back(f"#/{next_}" if next_ else ""), 302, {"cache-control": "no-store"})
            login.set_cookie(r, login.cookie, sid, None)  # 关掉浏览器就没有了
        r.delete_cookie(login.attempt, path="/", secure=login.secure, httponly=True, samesite="lax")
        return r

    @app.post("/api/auth/token")
    async def token(body: TokenIn, request: Request):
        """没有接统一登录时，用身份系统签发的令牌换会话。令牌不留在浏览器里。"""
        sync()
        if login.enabled and not s.token_login:
            raise HTTPException(403, "请用统一登录")
        if not request.headers.get(MARK):
            raise HTTPException(403, "请求不是从控制台页面发出的")
        try:
            claims = await login.verifier.verify(body.token.strip())
        except IdentityError as e:
            raise HTTPException(401, str(e)) from e
        if is_agent_token(claims):
            raise HTTPException(403, "Agent 身份不能登录控制台")
        code, why = admit(claims)
        if code:
            raise HTTPException(403 if code == "tenant" else 401, why)
        until = min(later(hours=s.session_hours), datetime.fromtimestamp(claims["exp"], UTC).isoformat(timespec="milliseconds"))
        r = JSONResponse({"ok": True}, headers={"cache-control": "no-store"})
        login.set_cookie(r, login.cookie, login.create(request.headers.get("user-agent", ""), claims, _iat(claims), until), None)
        return r

    @app.post("/api/auth/logout")
    async def logout(request: Request):
        if not request.headers.get(MARK):
            raise HTTPException(403, "请求不是从控制台页面发出的")
        url = ""
        if login.end(request) and login.enabled and not login.im:
            try:
                end = (await login.meta()).get("end_session_endpoint") or ""
                if end and not netcheck.problem(end, True):
                    url = f"{end}{'&' if '?' in end else '?'}{urlencode({'client_id': s.oidc_client_id, 'post_logout_redirect_uri': back('')})}"
            except _Failed as e:
                log.warning("身份系统没有退出：%s", e.why)
        r = JSONResponse({"url": url})
        r.delete_cookie(login.cookie, path="/", secure=login.secure, httponly=True, samesite="lax")
        return r
