"""对接身份系统之前先跑一遍：能不能用标准 OIDC 接，差什么，要写哪些配置。

python -m aigs.idpcheck https://签发方 [--discovery 配置地址] [--token-file 员工令牌.txt] [--agent-token-file Agent令牌.txt] [--audience aigs]
不需要密钥，也不会把令牌的内容打出来，只说字段有没有。
"""
import argparse
import json
import sys
from pathlib import Path

import httpx
import jwt

from .identity import ALGORITHMS, is_agent_token
from .idp import ClaimError, Profile, guess


def check_meta(issuer: str, meta: dict, moved: bool) -> list[tuple[str, str]]:
    """返回（ok / warn / bad, 说明）。"""
    out = []
    add = lambda ok, good, bad, level="bad": out.append(("ok", good) if ok else (level, bad))  # noqa: E731
    add(meta.get("issuer") == issuer, "签发方一致", f"配置里的签发方是 {meta.get('issuer')!r}，AIGS_IDP_ISSUERS 要照这个写")
    for k, label in (("authorization_endpoint", "登录地址"), ("token_endpoint", "换令牌地址"), ("jwks_uri", "公钥地址")):
        add(str(meta.get(k) or "").startswith("https://"), f"有{label}", f"没有{label}，或者不是 https")
    algs = set(meta.get("id_token_signing_alg_values_supported") or ["RS256"])
    add(bool(algs & set(ALGORITHMS)), "签名算法支持", f"签名算法 {'、'.join(sorted(algs))} 都不支持")
    add("code" in " ".join(meta.get("response_types_supported") or ["code"]), "支持授权码登录", "不支持授权码登录")
    pkce = meta.get("code_challenge_methods_supported")
    add(pkce is None or "S256" in pkce, "支持 PKCE" if pkce else "配置里没写支不支持 PKCE，登录时照样会带上，多数系统会忽略不认识的参数", "明确只支持别的 PKCE 方式，登录不了")
    auth = set(meta.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"])
    add(bool(auth & {"client_secret_basic", "client_secret_post", "none"}), "客户端认证方式支持", f"只支持 {'、'.join(sorted(auth))}，控制台登录用不了")
    if moved:
        out.append(("warn", "配置地址不在签发方下面，要设 AIGS_OIDC_DISCOVERY_URL"))
    if "client_credentials" not in (meta.get("grant_types_supported") or ["client_credentials"]):
        out.append(("warn", "没写支持客户端凭据模式：Agent 可能拿不到自己的令牌，只能走员工委托"))
    return out


def check_token(claims: dict, profile: Profile, agent: bool, now_audience: str) -> list[tuple[str, str]]:
    out = []
    aud = claims.get("aud")
    out.append(("ok", "受众对得上") if now_audience in ([aud] if isinstance(aud, str) else aud or []) else ("bad", f"令牌的受众是 {aud!r}，要和 AIGS_IDP_AUDIENCE 一致"))
    try:
        c = profile.normalize(claims, "roles")
    except ClaimError as e:
        return [*out, ("bad", str(e))]
    if is_agent_token(c) != agent:
        return [*out, ("bad", "这是员工的令牌，不是 Agent 自己的" if agent else "这是 Agent 自己的令牌，不是员工的")]
    if agent:
        return [*out, ("ok", "认得出是 Agent 自己的令牌")]
    out.append(("ok", f"员工编号取自 {profile.user_claim or 'sub'}"))
    out.append(("ok", f"读到 {len(c['roles'])} 个角色") if c.get("roles") else ("warn", c.get("roles_note") or f"没有读到角色（按 {profile.roles_path} 找的）。现有字段：{'、'.join(sorted(claims))}"))
    if not (c.get("azp") or c.get("client_id")):
        out.append(("warn", "没有写是哪个客户端申请的（azp 或 client_id）：员工委托时认不出 Agent，要另外带 X-AIGS-Agent-Token"))
    return out


def main(argv: list[str] | None = None, transport=None) -> int:
    p = argparse.ArgumentParser(prog="python -m aigs.idpcheck")
    p.add_argument("issuer")
    p.add_argument("--discovery", default="")
    p.add_argument("--audience", default="aigs")
    p.add_argument("--kind", default="")
    p.add_argument("--roles", default="roles")
    p.add_argument("--token-file", default="")
    p.add_argument("--agent-token-file", default="")
    a = p.parse_args(argv)
    usual = a.issuer.rstrip("/") + "/.well-known/openid-configuration"
    try:
        with httpx.Client(timeout=10, transport=transport, follow_redirects=True) as h:
            meta = h.get(a.discovery or usual).raise_for_status().json()
    except (httpx.HTTPError, ValueError) as e:
        print(f"[不行] 读不到 {a.discovery or usual}：{type(e).__name__}。没有标准 OIDC 的，中间要放一个有的（见部署文档 §3.9）")
        return 1
    kind = a.kind or guess(a.issuer)
    rows = check_meta(a.issuer, meta, bool(a.discovery) and a.discovery != usual)
    for file, agent in ((a.token_file, False), (a.agent_token_file, True)):
        if file:
            try:
                claims = jwt.decode(Path(file).read_text("utf-8").strip(), options={"verify_signature": False})
                rows += check_token(claims, Profile(kind, a.audience, a.roles), agent, a.audience)
            except jwt.PyJWTError:
                rows.append(("bad", f"{'Agent' if agent else '员工'}的令牌不是 JWT，网关校验不了。要让身份系统签发 JWT 格式的访问令牌"))
    for level, text in rows:
        print(f"[{ {'ok': '可以', 'warn': '注意', 'bad': '不行'}[level]}] {text}")
    print("\n配置：")
    env = {"AIGS_IDP_ISSUERS": a.issuer, "AIGS_IDP_JWKS_URLS": meta.get("jwks_uri", ""), "AIGS_IDP_AUDIENCE": a.audience, "AIGS_IDP_KINDS": kind, **({"AIGS_OIDC_DISCOVERY_URL": a.discovery} if a.discovery else {})}
    print("\n".join(f"{k}={v}" for k, v in env.items()))
    print(json.dumps({"ok": not any(x == "bad" for x, _ in rows)}))
    return int(any(x == "bad" for x, _ in rows))


if __name__ == "__main__":
    sys.exit(main())
