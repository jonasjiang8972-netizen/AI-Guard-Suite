"""演示用身份系统：签发测试账号的令牌。只用于演示和测试，不做任何认证，不能部署到真实环境。"""
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, HTTPException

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
    "cust-1001": {"name": "测试客户 1001", "title": "外部客户", "roles": ["customer"], "customer_id": "C1001"},
}
AGENTS = {"cs-bot", "ticket-agent", "crm-connector", "lowcode-agent", "night-batch", "unknown-bot"}


class DemoIdp:
    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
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

        @app.post("/token")
        def token(body: dict):
            if body.get("user") not in USERS:
                raise HTTPException(404, "没有这个演示账号")
            return {"token": self.user(body["user"])}

        return app
