"""演示用身份系统：签发测试账号的令牌。只用于演示和测试，不做任何认证，不能部署到真实环境。"""
import base64
import hashlib
import secrets
import time
from html import escape
from urllib.parse import parse_qs, quote, urlencode

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

ISSUER = "https://idp.demo.invalid"
USERS = {
    "sun.sec": {"name": "孙岚", "title": "安全管理员", "roles": ["secadmin"], "department": "信息安全部"},
    "zhou.appr": {"name": "周衡", "title": "流程审批人（主负责人）", "roles": ["approver"], "department": "信息安全部"},
    "wu.appr": {"name": "吴宁", "title": "流程审批人（A 岗）", "roles": ["approver"], "department": "信息安全部"},
    "qian.sys": {"name": "钱越", "title": "系统管理员", "roles": ["sysadmin"], "department": "信息中心"},
    "zhao.op": {"name": "赵敏", "title": "操作员（SOC 值班）", "roles": ["operator"], "department": "信息安全部"},
    "li.audit": {"name": "李正", "title": "审计管理员", "roles": ["auditor"], "department": "内审部"},
    "xu.audit": {"name": "徐芳", "title": "审计管理员（第二位）", "roles": ["auditor"], "department": "内审部"},
    "he.super": {"name": "何静", "title": "受限超级管理员", "roles": ["superadmin"], "department": "信息中心"},
    "gao.op": {"name": "高远", "title": "操作员（只管电商资源域）", "roles": [], "department": "电商子公司"},
    "wang.emp": {"name": "王可", "title": "工单系统员工", "roles": ["ticket_staff"], "department": "采购部"},
    "liu.emp": {"name": "刘洋", "title": "工单系统员工（演示离职）", "roles": ["ticket_staff"], "department": "采购部"},
    "chen.emp": {"name": "陈默", "title": "普通员工", "roles": ["staff"], "department": "行政部"},
    "lin.super": {"name": "林远", "title": "华东子公司 受限超级管理员", "roles": [], "department": "华东子公司", "aigs_tenant": "east"},
    "tang.audit": {"name": "唐宁", "title": "华东子公司 审计管理员", "roles": [], "department": "华东子公司", "aigs_tenant": "east"},
    "ma.sec": {"name": "马骁", "title": "华东子公司 安全管理员", "roles": ["secadmin"], "department": "华东子公司", "aigs_tenant": "east"},
    "ke.sys": {"name": "柯敏", "title": "华东子公司 系统管理员", "roles": ["sysadmin"], "department": "华东子公司", "aigs_tenant": "east"},
    "fan.emp": {"name": "范悦", "title": "华东子公司 工单员工", "roles": ["ticket_staff"], "department": "华东子公司", "aigs_tenant": "east"},
    "song.vendor": {"name": "宋远", "title": "服务商运维", "roles": ["vendor"], "department": "服务商", "amr": ["pwd", "mfa"]},
    "cust-1001": {"name": "测试客户 1001", "title": "外部客户", "roles": ["customer"], "customer_id": "C1001"},
}
AGENTS = {"cs-bot", "ticket-agent", "crm-connector", "lowcode-agent", "night-batch", "logi-agent", "unknown-bot"}


class DemoIdp:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        self.codes: dict[str, dict] = {}
        self.jwks = {"keys": [{**jwk, "kid": "demo", "use": "sig", "alg": "RS256"}]}

    def _sign(self, claims: dict, ttl: int) -> str:
        now = int(time.time())
        return jwt.encode({"iss": ISSUER, "aud": "aigs", "iat": now, "exp": now + ttl, **claims}, self.key, "RS256", headers={"kid": "demo"})

    def user(self, uid: str, client: str = "", ttl: int = 8 * 3600) -> str:
        u = {k: v for k, v in USERS[uid].items() if k != "title"}
        return self._sign({"sub": uid, **u, **({"azp": client} if client else {})}, ttl)

    def agent(self, client: str, ttl: int = 3600) -> str:
        return self._sign({"sub": client, "client_id": client}, ttl)

    def app(self) -> FastAPI:
        app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

        @app.get("/jwks")
        def jwks():
            return self.jwks

        @app.get("/users")
        def users():
            return [{"id": k, "name": v["name"], "title": v["title"], "tenant": v.get("aigs_tenant", "")} for k, v in USERS.items() if k not in ("cust-1001", "liu.emp")]

        # 授权码流程，行为和真实的身份系统一致，只是不问密码
        @app.get("/.well-known/openid-configuration")
        def discovery(request: Request):
            base = str(request.base_url).rstrip("/")
            return {"issuer": ISSUER, "authorization_endpoint": f"{base}/authorize", "token_endpoint": f"{base}/oidc/token", "jwks_uri": f"{base}/jwks", "end_session_endpoint": f"{base}/logout",
                    "response_types_supported": ["code"], "code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": ["client_secret_basic"]}

        @app.get("/authorize")
        def authorize(request: Request, client_id: str, redirect_uri: str, state: str, nonce: str, code_challenge: str, code_challenge_method: str, response_type: str, login_hint: str = ""):
            if response_type != "code" or code_challenge_method != "S256" or not redirect_uri.endswith("/api/auth/callback"):
                raise HTTPException(400, "登录请求不正确")
            if login_hint not in USERS:
                q = {k: v for k, v in request.query_params.items() if k != "login_hint"}
                links = "".join(f'<li><a href="?{escape(urlencode(q))}&login_hint={quote(u)}">{escape(v["name"])}（{escape(v["title"])}）</a></li>' for u, v in USERS.items() if u != "cust-1001")
                return HTMLResponse(f"<!doctype html><meta charset=utf-8><title>演示身份系统</title><h1>选一个演示账号</h1><ul>{links}</ul>")
            code = secrets.token_urlsafe(24)
            self.codes[code] = {"user": login_hint, "client": client_id, "redirect": redirect_uri, "nonce": nonce, "challenge": code_challenge, "until": time.time() + 60}
            return RedirectResponse(f"{redirect_uri}?{urlencode({'code': code, 'state': state})}", 302)

        @app.post("/oidc/token")
        async def exchange(request: Request):
            form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
            a = self.codes.pop(form.get("code", ""), None)  # 只能用一次
            got = base64.urlsafe_b64encode(hashlib.sha256(form.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
            if not a or a["until"] < time.time() or (a["client"], a["redirect"], a["challenge"]) != (form.get("client_id"), form.get("redirect_uri"), got):
                raise HTTPException(400, "授权码不正确")
            u = {k: v for k, v in USERS[a["user"]].items() if k != "title"}
            return {"id_token": self._sign({"sub": a["user"], **u, "aud": a["client"], "azp": a["client"], "nonce": a["nonce"]}, 300), "access_token": self.user(a["user"], a["client"], 300), "token_type": "Bearer", "expires_in": 300}

        @app.get("/logout")
        def logout(post_logout_redirect_uri: str = ""):
            return RedirectResponse(post_logout_redirect_uri, 302) if post_logout_redirect_uri.startswith("http://127.0.0.1:") else {"ok": True}

        @app.post("/token")
        def token(body: dict):
            if body.get("user") not in USERS:
                raise HTTPException(404, "没有这个演示账号")
            return {"token": self.user(body["user"])}

        return app
