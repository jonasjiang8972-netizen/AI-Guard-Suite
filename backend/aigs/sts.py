"""平台自带的令牌服务：把"员工 + Agent"换成只给一个后端用的短期子令牌（FR-16，架构 §11）。

语义按 RFC 8693 的委托：sub 是员工，act 是 Agent；Agent 自主调用时 sub 就是 Agent，没有 act。
签名私钥启动时在内存里生成，不落盘、不下发；公钥经控制面汇总后由 MCP 网关的 /sts/jwks 公布。
"""
import secrets
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from .identity import Identity

ALG = "ES256"


class TokenService:
    def __init__(self, issuer: str, ttl: int):
        self.issuer, self.ttl = issuer, ttl
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.kid = secrets.token_hex(8)
        self.jwk = {**jwt.algorithms.ECAlgorithm.to_jwk(self.key.public_key(), as_dict=True), "kid": self.kid, "use": "sig", "alg": ALG}

    def _sign(self, claims: dict, audience: str, scope: str) -> str:
        now = int(time.time())
        return jwt.encode({"iss": self.issuer, "aud": audience, "iat": now, "nbf": now - 5, "exp": now + self.ttl, "jti": secrets.token_hex(12), "scope": scope, **claims},
                          self.key, ALG, headers={"kid": self.kid, "typ": "at+jwt"})

    def exchange(self, ident: Identity, audience: str, scope: str) -> str:
        """员工没有身份、Agent 也没有身份时换不出令牌，返回空串。"""
        agent = ident.agent_client_id
        if ident.user_id:
            return self._sign({"sub": ident.user_id, **({"client_id": agent, "act": {"sub": agent}} if agent else {})}, audience, scope)
        return self._sign({"sub": agent, "client_id": agent}, audience, scope) if agent else ""

    def service(self, audience: str) -> str:
        """控制面自己读取工具清单时用，不代表任何员工或 Agent。"""
        return self._sign({"sub": "aigs-control", "client_id": "aigs-control"}, audience, "tools:list")


def scope_of(method: str, tool: str) -> str:
    return f"tools:call:{tool}" if method == "tools/call" else "tools:list" if method == "tools/list" else method.replace("/", ":")
