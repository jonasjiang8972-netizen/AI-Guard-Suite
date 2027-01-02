"""身份判定：校验客户 IdP 签发的 JWT，并把调用分成三条路径（FR-17）。"""
import time
from dataclasses import dataclass, field

import httpx
import jwt

from .idp import ClaimError, profiles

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
    # 令牌签发时间，和吊销时间比较用；没写签发时间的按 0 算，遇到吊销一律不认
    user_iat: int = 0
    agent_iat: int = 0

    def user_keys(self) -> set[str]:
        """员工的各种标识。身份系统推送过来的账号不一定用 sub 做编号，所以都比一遍。"""
        return {str(v).lower() for k in ("sub", "raw_sub", "oid", "preferred_username", "upn", "email") if (v := self.user_claims.get(k))}

    def delegation(self) -> list[dict]:
        if self.path != "delegated":
            return []
        return [{"subject": self.user_id, "actor": self.agent_client_id or "未声明"}]


class TokenVerifier:
    def __init__(self, issuers: str, jwks_urls: str, audience: str, roles_claim: str = "roles", console_issuers: str = "", tenant_claim: str = "aigs_tenant",
                 kinds: str = "", user_claims: str = "", role_map: str = ""):
        iss = [x.strip() for x in issuers.split(",") if x.strip()]
        urls = [x.strip() for x in jwks_urls.split(",") if x.strip()]
        if len(iss) != len(urls):
            raise RuntimeError("AIGS_IDP_ISSUERS 与 AIGS_IDP_JWKS_URLS 的数量必须一致")
        self.jwks_by_issuer = dict(zip(iss, urls, strict=True))
        self.audience = audience
        # roles_claim 可以是路径；读出来之后统一放在一个字段里
        self.profiles = profiles(iss, audience, kinds, roles_claim, user_claims, role_map)
        self.roles_claim = "roles"
        self._console = [x.strip() for x in console_issuers.split(",") if x.strip()]
        self.tenant, self.tenant_claim = None, tenant_claim
        self.configure(None)
        self._keys: dict[str, tuple[float, dict]] = {}

    # 用飞书、钉钉、企业微信登录控制台时的签发方，只出现在控制台的会话里，网关不认
    login_issuer = None

    def configure(self, tenant: dict | None):
        """tenant 是控制面下发的租户信息。有自己身份系统的租户，以它的第一个签发方为主。"""
        if tenant == self.tenant and tenant is not None:
            return
        self.tenant = tenant
        own = [i for i in (tenant or {}).get("issuers") or [] if i in self.jwks_by_issuer]
        self.primary = own[0] if own else next(iter(self.jwks_by_issuer), "")
        self.console_issuers = own or self._console or [self.primary]

    def belongs(self, claims: dict) -> bool:
        """这个员工是不是这个租户的。令牌里写了租户就以它为准；没写时，看是谁签发的。"""
        t = self.tenant or {"id": "main"}
        tags = claims.get(self.tenant_claim)
        if tags:
            return t["id"] in ([tags] if isinstance(tags, str) else tags)
        if t["id"] == "main":
            return claims.get("iss") not in (t.get("foreign") or [])
        return claims.get("iss") in (t.get("issuers") or [])

    async def _key(self, issuer: str, kid: str):
        fetched, keys = self._keys.get(issuer, (float("-inf"), {}))  # 机器刚启动时 monotonic 也很小，不能拿 0 当“很久以前”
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
            claims = jwt.decode(
                token, key, algorithms=ALGORITHMS, audience=self.audience, issuer=issuer,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
            return self.place(claims, issuer)
        except jwt.ExpiredSignatureError as e:
            raise IdentityError("令牌已过期") from e
        except jwt.PyJWTError as e:
            raise IdentityError("令牌校验未通过") from e

    def place(self, claims: dict, issuer: str) -> dict:
        """把各家的字段统一，再按这个租户的主签发方编号。"""
        try:
            return self.locate(self.profiles[issuer].normalize(claims, self.roles_claim), issuer)
        except ClaimError as e:
            raise IdentityError(str(e)) from e

    def locate(self, claims: dict, issuer: str) -> dict:
        """编号只在一个签发方里唯一。主签发方的保持原样，其余的加上签发方，免得两边的 1001 被当成同一个人。

        base_sub 是没加签发方的编号：同一个人进别的租户时，要按那个租户的主签发方重新编。
        """
        base = claims.get("base_sub") or claims["sub"]
        claims = {**claims, "sub": base, "base_sub": base}
        if issuer == self.primary:
            return claims
        suffix = "@" + issuer.split("://", 1)[-1].rstrip("/")
        return {**claims, "raw_sub": claims.get("raw_sub") or base, **{k: f"{claims[k]}{suffix}" for k in ("sub", "client_id", "azp") if claims.get(k)}}

    def console_roles(self, claims: dict) -> list[str]:
        """能当控制台角色用的。默认只认第一个签发方：合作方的身份系统里有人叫 secadmin，不等于他是我们的安全管理员。"""
        return self.roles(claims) if (claims.get("iss") in self.console_issuers or claims.get("iss") == self.login_issuer) and self.belongs(claims) else []

    def roles(self, claims: dict) -> list[str]:
        return claims.get(self.roles_claim) or []


def _client_id(claims: dict) -> str:
    return str(claims.get("client_id") or claims.get("azp") or "")


def _iat(claims: dict) -> int:
    v = claims.get("iat")
    return int(v) if isinstance(v, int | float) else 0


def is_agent_token(claims: dict) -> bool:
    """客户端凭据模式签发的令牌代表 Agent 自己：sub 就是客户端本身，或明确标了 grant 类型。"""
    return claims.get("gty") == "client-credentials" or (bool(_client_id(claims)) and claims["sub"] == _client_id(claims))


def revoked(ident: Identity, revocations: dict[tuple[str, str], int], disabled: set[str]) -> str:
    """令牌是否已经作废，返回原因。母令牌就是员工登录时的令牌，吊销后要重新登录才能再委托 Agent。"""
    if ident.user_id:
        if ident.user_keys() & disabled:
            return "员工账号已在身份系统中禁用"
        since = max((revocations.get(("user", k), -1) for k in ident.user_keys()), default=-1)
        if ident.user_iat <= since:
            return "这名员工的授权已被吊销，需要重新登录"
    if ident.agent_client_id and ident.agent_iat <= revocations.get(("agent", ident.agent_client_id), -1):
        return "这个 Agent 的令牌已被吊销"
    return ""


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
    # 别的租户的员工带着有效令牌也不行：角色名可能一样，不能让子公司甲的“工单员”用上子公司乙的授权
    for claims in (user_claims, agent_claims if agent_claims and agent_claims.get(verifier.tenant_claim) else None):
        if claims and not verifier.belongs(claims):
            raise IdentityError("令牌不属于这个租户")
    if agent_claims:
        ident.agent_client_id = _client_id(agent_claims) or agent_claims["sub"]
        ident.agent_iat = _iat(agent_claims)
    if user_claims:
        ident.path = "delegated"
        ident.basis = "带员工令牌" + ("和 Agent 身份" if agent_claims else "，Agent 身份取自令牌的客户端字段")
        ident.user_id = str(user_claims["sub"])
        ident.user_name = str(user_claims.get("name") or user_claims.get("preferred_username") or ident.user_id)
        ident.department = str(user_claims.get("department") or "")
        ident.user_roles = verifier.roles(user_claims)
        ident.user_claims = user_claims
        ident.user_iat = _iat(user_claims)
        if not ident.agent_client_id:
            ident.agent_client_id, ident.agent_iat = _client_id(user_claims), ident.user_iat
    elif agent_claims:
        ident.path = "nhi"
        ident.basis = "只带 Agent 自己的身份"
    return ident
