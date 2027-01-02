"""平台自带的令牌服务：把"员工 + Agent"换成只给一个后端用的短期子令牌（FR-16，架构 §11）。

语义按 RFC 8693 的委托：sub 是员工，act 是 Agent；Agent 自主调用时 sub 就是 Agent，没有 act。
签名密钥由控制面统一生成并轮换（control/signing.py），网关收到的是密文，用主密钥解开后只放内存。公钥由 MCP 网关的 /sts/jwks 公布。
"""
import secrets
import time
from datetime import datetime
from types import SimpleNamespace

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from .common import sha256
from .identity import Identity
from .originals import unseal

ALG = "ES256"


def new_key() -> tuple[str, ec.EllipticCurvePrivateKey, dict]:
    key, kid = ec.generate_private_key(ec.SECP256R1()), secrets.token_hex(8)
    return kid, key, {**jwt.algorithms.ECAlgorithm.to_jwk(key.public_key(), as_dict=True), "kid": kid, "use": "sig", "alg": ALG}


def wrap_key(hash_key: str) -> str:
    """加密私钥用的密钥，从主密钥推算。"""
    return sha256(f"signing|{hash_key}")


class TokenService:
    def __init__(self, issuer: str, ttl: int):
        self.issuer, self.ttl = issuer, ttl
        # 还没拿到共用密钥时先用自己的：控制面是旧版本，或者在沙箱里
        self.kid, self.key, self.jwk = new_key()
        self._keys: list[tuple[float, str, ec.EllipticCurvePrivateKey]] = []
        self._loaded: list[str] = []

    def load(self, shared: list[dict], hash_key: str):
        """换上控制面下发的密钥，包括还没到启用时间的。"""
        if [k["kid"] for k in shared] == self._loaded:
            return
        self._keys = sorted(((datetime.fromisoformat(k["active_at"]).timestamp(), k["kid"], load_pem_private_key(unseal(wrap_key(hash_key), SimpleNamespace(**k["secret"]), k["kid"]).encode(), None))
                             for k in shared if k.get("secret")), key=lambda x: x[:2])
        self._loaded = [k["kid"] for k in shared]

    @property
    def shared(self) -> bool:
        return bool(self._keys)

    def _now(self) -> tuple[str, ec.EllipticCurvePrivateKey]:
        """已经启用的里面最新的一把。"""
        if not self._keys:
            return self.kid, self.key
        ready = [k for k in self._keys if k[0] <= time.time()] or self._keys[:1]
        return ready[-1][1:]

    def _sign(self, claims: dict, audience: str, scope: str) -> str:
        now, (kid, key) = int(time.time()), self._now()
        return jwt.encode({"iss": self.issuer, "aud": audience, "iat": now, "nbf": now - 5, "exp": now + self.ttl, "jti": secrets.token_hex(12), "scope": scope, **claims},
                          key, ALG, headers={"kid": kid, "typ": "at+jwt"})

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
