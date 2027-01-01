"""身份判定：校验客户 IdP 签发的 JWT，并把调用分成三条路径（FR-17）。"""
import time
from dataclasses import dataclass, field

import httpx
import jwt

ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"]


class IdentityError(Exception):
    pass


@dataclass
class Identity:
    path: str = "shadow"  # delegated | nhi | shadow
    basis: str = "请求里没有员工令牌，也没有 Agent 身份"
    user_id: str = ""
    user_name: str = ""
    department: str = ""
    user_roles: list[str] = field(default_factory=list)
    user_claims: dict = field(default_factory=dict)
    agent_client_id: str = ""

    def delegation(self) -> list[dict]:
        if self.path != "delegated":
            return []
        return [{"subject": self.user_id, "actor": self.agent_client_id or "未声明"}]


class TokenVerifier:
    def __init__(self, issuers: str, jwks_urls: str, audience: str, roles_claim: str = "roles"):
        iss = [x.strip() for x in issuers.split(",") if x.strip()]
        urls = [x.strip() for x in jwks_urls.split(",") if x.strip()]
        if len(iss) != len(urls):
            raise RuntimeError("AIGS_IDP_ISSUERS 与 AIGS_IDP_JWKS_URLS 的数量必须一致")
        self.jwks_by_issuer = dict(zip(iss, urls, strict=True))
        self.audience = audience
        self.roles_claim = roles_claim
        self._keys: dict[str, tuple[float, dict]] = {}

    async def _key(self, issuer: str, kid: str):
        fetched, keys = self._keys.get(issuer, (0.0, {}))
        # 遇到没见过的 kid 说明 IdP 换了密钥，立即重取；用 10 秒间隔防止伪造 kid 打爆 IdP
        if kid not in keys and time.monotonic() - fetched > 10 or time.monotonic() - fetched > 3600:
            try:
                async with httpx.AsyncClient(timeout=3) as client:
                    data = (await client.get(self.jwks_by_issuer[issuer])).raise_for_status().json()
                keys = {k["kid"]: jwt.PyJWK(k).key for k in data["keys"] if k.get("kid")}
                self._keys[issuer] = (time.monotonic(), keys)
            except (httpx.HTTPError, KeyError, ValueError, jwt.PyJWTError) as e:
                if kid not in keys:
                    raise IdentityError("取不到身份系统的公钥") from e
        if kid not in keys:
            raise IdentityError("令牌签名密钥未知")
        return keys[kid]

    async def verify(self, token: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
            issuer = jwt.decode(token, options={"verify_signature": False}).get("iss", "")
            if issuer not in self.jwks_by_issuer:
                raise IdentityError("令牌签发方不在信任清单里")
            if header.get("alg") not in ALGORITHMS:
                raise IdentityError("令牌签名算法不允许")
            key = await self._key(issuer, header.get("kid", ""))
            return jwt.decode(
                token, key, algorithms=ALGORITHMS, audience=self.audience, issuer=issuer,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.ExpiredSignatureError as e:
            raise IdentityError("令牌已过期") from e
        except jwt.PyJWTError as e:
            raise IdentityError("令牌校验未通过") from e

    def roles(self, claims: dict) -> list[str]:
        value = claims.get(self.roles_claim) or []
        return [value] if isinstance(value, str) else [str(x) for x in value]


def _client_id(claims: dict) -> str:
    return str(claims.get("client_id") or claims.get("azp") or "")


def is_agent_token(claims: dict) -> bool:
    """客户端凭据模式签发的令牌代表 Agent 自己：sub 就是客户端本身，或明确标了 grant 类型。"""
    return claims.get("gty") == "client-credentials" or (bool(_client_id(claims)) and claims["sub"] == _client_id(claims))


async def classify(verifier: TokenVerifier, authorization: str, agent_header: str) -> Identity:
    """带员工令牌走委托路径；只带 Agent 身份走非人身份路径；都没有是影子 Agent。

    令牌存在但校验失败时抛 IdentityError，不降级成影子 Agent，否则过期令牌在观察期会被放过。
    """
    ident = Identity()
    agent_claims = None
    user_claims = None
    if authorization.lower().startswith("bearer "):
        claims = await verifier.verify(authorization[7:].strip())
        if is_agent_token(claims):
            agent_claims = claims
        else:
            user_claims = claims
    if agent_header:
        claims = await verifier.verify(agent_header.removeprefix("Bearer ").strip())
        if not is_agent_token(claims):
            raise IdentityError("X-AIGS-Agent-Token 里不是 Agent 身份")
        agent_claims = claims
    if agent_claims:
        ident.agent_client_id = _client_id(agent_claims) or agent_claims["sub"]
    if user_claims:
        ident.path = "delegated"
        ident.basis = "带员工令牌" + ("和 Agent 身份" if agent_claims else "，Agent 身份取自令牌的客户端字段")
        ident.user_id = str(user_claims["sub"])
        ident.user_name = str(user_claims.get("name") or user_claims.get("preferred_username") or ident.user_id)
        ident.department = str(user_claims.get("department") or "")
        ident.user_roles = verifier.roles(user_claims)
        ident.user_claims = user_claims
        ident.agent_client_id = ident.agent_client_id or _client_id(user_claims)
    elif agent_claims:
        ident.path = "nhi"
        ident.basis = "只带 Agent 自己的身份"
    return ident
