"""各家身份系统的令牌长得不一样，在这里统一成一种，后面的代码只认统一后的字段。

- sub：员工编号。同一个人登录控制台和登录业务应用时必须一样，否则“本人确认”对不上人
- roles：角色，放在 roles_claim 指定的字段里
- gty=client-credentials、client_id：这是 Agent 自己的令牌，不代表员工
"""
import json
from urllib.parse import urlsplit

KINDS = ("generic", "entra", "keycloak", "okta")


class ClaimError(Exception):
    pass


def guess(issuer: str) -> str:
    u = urlsplit(issuer)
    host = u.hostname or ""
    if host in ("login.microsoftonline.com", "login.partner.microsoftonline.cn", "login.microsoftonline.us", "sts.windows.net", "sts.chinacloudapi.cn"):
        return "entra"
    if "/realms/" in u.path:
        return "keycloak"
    if host.endswith((".okta.com", ".oktapreview.com", ".okta-emea.com")):
        return "okta"
    return "generic"


def dig(claims: dict, paths: str) -> list[str]:
    """按路径取角色，例如 realm_access.roles。几个路径用逗号隔开，结果合并。字段名本身带点的，先按整名找。"""
    out: list[str] = []
    for path in (p.strip() for p in paths.split(",") if p.strip()):
        value = claims.get(path)
        if value is None:
            value = claims
            for part in path.split("."):
                value = value.get(part) if isinstance(value, dict) else None
        out += [value] if isinstance(value, str) else [str(x) for x in value] if isinstance(value, list) else []
    return list(dict.fromkeys(out))


class Profile:
    """一个签发方的规则。"""

    def __init__(self, kind: str, audience: str, roles: str = "", user_claim: str = "", role_map: dict[str, str] | None = None):
        if kind not in KINDS:
            raise RuntimeError(f"AIGS_IDP_KINDS 只能是 {'、'.join(KINDS)}，写的是 {kind!r}")
        # Keycloak 默认把角色放在嵌套字段里
        self.kind, self.audience, self.role_map = kind, audience, role_map or {}
        self.roles_path = roles if roles and (roles != "roles" or kind != "keycloak") else f"realm_access.roles,resource_access.{audience}.roles,roles" if kind == "keycloak" else "roles"
        self.user_claim = user_claim or {"entra": "oid"}.get(kind, "")

    def _app(self, c: dict) -> str:
        """这是不是 Agent 自己的令牌。是的话返回它的客户端编号。"""
        client = str(c.get("client_id") or c.get("azp") or c.get("appid") or c.get("cid") or "")
        if c.get("gty") == "client-credentials" or client and c.get("sub") == client:
            return client or str(c.get("sub"))
        if self.kind == "entra":
            # 员工的令牌一定有 scp；应用自己的令牌没有，而且 oid 就是 sub。idtyp 是可选字段，配了更准
            if c.get("idtyp") == "app" or client and not c.get("scp") and not c.get("nonce") and c.get("oid") and c.get("oid") == c.get("sub"):
                return client
        if self.kind == "keycloak" and client and str(c.get("preferred_username") or "") == f"service-account-{client}".lower():
            return client
        return ""

    def normalize(self, claims: dict, field: str) -> dict:
        c = dict(claims)
        roles = dig(c, self.roles_path)
        roles += [m for r in roles if (m := self.role_map.get(r)) and m not in roles]
        if roles:
            c[field] = roles
        elif "groups" in self.roles_path and ("groups" in (c.get("_claim_names") or {}) or c.get("hasgroups")):
            c["roles_note"] = "你所在的组太多，Entra ID 没有把组写进令牌，所以读不到角色。请管理员改用应用角色，或者只输出分配给这个应用的组。"
        if client := self._app(c):
            return {**c, "gty": "client-credentials", "client_id": client}
        if c.get("gty") == "client-credentials":
            return c
        if self.user_claim:
            uid = c.get(self.user_claim)
            if not uid:
                raise ClaimError(f"令牌里没有 {self.user_claim}，认不出是哪个员工" + ("，请求令牌时要带上 profile 权限" if self.kind == "entra" else ""))
            c |= {"raw_sub": str(c["sub"]), "sub": str(uid)}
        elif self.kind == "okta" and c.get("uid"):
            # Okta 的身份令牌里 sub 是员工编号，访问令牌里 sub 是登录名、编号在 uid
            c |= {"raw_sub": str(c["sub"]), "sub": str(c["uid"])}
        if c.get("appid") and not c.get("azp"):
            c["azp"] = c["appid"]
        if c.get("cid") and not c.get("azp"):
            c["azp"] = c["cid"]
        return c


def profiles(issuers: list[str], audience: str, kinds: str, roles: str, user_claims: str, role_map: str) -> dict[str, Profile]:
    """kinds、user_claims 和签发方一一对应，用逗号隔开；空着的按地址判断。"""
    ks, us = ([x.strip() for x in v.split(",")] if v else [] for v in (kinds, user_claims))
    if max(len(ks), len(us)) > len(issuers):
        raise RuntimeError("AIGS_IDP_KINDS、AIGS_IDP_USER_CLAIMS 的数量不能比 AIGS_IDP_ISSUERS 多")
    at = lambda v, i: v[i] if i < len(v) else ""  # noqa: E731
    try:
        mapping = {str(k): str(v) for k, v in json.loads(role_map).items()} if role_map else {}
    except (ValueError, AttributeError) as e:
        raise RuntimeError('AIGS_ROLE_MAP 要写成 JSON，例如 {"安全管理员组": "secadmin"}') from e
    return {iss: Profile(at(ks, i) or guess(iss), audience, roles, at(us, i), mapping) for i, iss in enumerate(issuers)}
