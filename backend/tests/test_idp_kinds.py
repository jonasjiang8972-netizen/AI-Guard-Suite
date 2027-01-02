"""几家身份系统的令牌格式。字段按各家公开文档写，不是从真实系统抓的。"""
import asyncio
import time
from types import SimpleNamespace

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from aigs import identity
from aigs.demo.idp import ISSUER
from aigs.identity import Identity, IdentityError, TokenVerifier, classify, is_agent_token
from aigs.idp import guess
from tests.test_login import PAGE, sign_in

ENTRA = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
KC = "https://sso.corp.example/realms/corp"
OKTA = "https://corp.okta.com/oauth2/aus1"
API = "6e74172b-be56-4843-9ff4-e66a39bb12e3"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OID, OID2 = "aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000009"


def verifier(issuer, **k) -> TokenVerifier:
    v = TokenVerifier(issuer, ",".join(["http://127.0.0.1/jwks"] * len(issuer.split(","))), API, **k)
    v._keys = {i: (time.monotonic(), {"k": KEY.public_key()}) for i in v.jwks_by_issuer}
    return v


def tok(issuer, **c) -> str:
    now = int(time.time())
    return jwt.encode({"iss": issuer, "aud": API, "iat": now, "exp": now + 60, **c}, KEY, "RS256", headers={"kid": "k"})


def test_kind_is_guessed_from_the_address():
    assert [guess(x) for x in (ENTRA, KC, OKTA, "https://adfs.corp.example/adfs", "https://login.partner.microsoftonline.cn/x/v2.0")] == ["entra", "keycloak", "okta", "generic", "entra"]
    assert guess("https://login.microsoftonline.com.evil.example/x") == "generic"
    with pytest.raises(RuntimeError, match="AIGS_IDP_KINDS"):
        verifier(KC, kinds="azure")
    with pytest.raises(RuntimeError, match="AIGS_ROLE_MAP"):
        verifier(KC, role_map="[1]")


async def test_entra():
    v = verifier(ENTRA, role_map='{"AIGS.SecurityAdmin": "secadmin"}')
    # 同一个人在两个应用里 sub 不同、oid 相同：员工编号要用 oid
    user = dict(oid=OID, azp="web-app", scp="access_as_user", roles=["AIGS.SecurityAdmin"], name="孙岚")
    a, b = [await v.verify(tok(ENTRA, sub=s, **user)) for s in ("pair-1", "pair-2")]
    assert a["sub"] == b["sub"] == OID and a["raw_sub"] == "pair-1" and not is_agent_token(a)
    assert v.console_roles(a) == ["AIGS.SecurityAdmin", "secadmin"]
    # 应用自己的令牌：没有 scp，oid 就是 sub。带不带可选字段 idtyp 都要认得出
    for extra in ({}, {"idtyp": "app"}):
        ident = await classify(v, "Bearer " + tok(ENTRA, sub=OID2, oid=OID2, azp="agent-app", roles=["Tickets.Read"], **extra), "")
        assert (ident.path, ident.agent_client_id) == ("nhi", "agent-app"), extra
    # 员工令牌加应用令牌是委托
    ident = await classify(v, "Bearer " + tok(ENTRA, sub="pair-1", **user), tok(ENTRA, sub=OID2, oid=OID2, azp="agent-app"))
    assert (ident.path, ident.user_id, ident.agent_client_id) == ("delegated", OID, "agent-app")
    with pytest.raises(IdentityError, match="oid.*profile"):
        await v.verify(tok(ENTRA, sub="pair-1", azp="web-app", scp="x"))


async def test_entra_says_why_roles_are_missing_when_there_are_too_many_groups():
    v = verifier(ENTRA, roles_claim="groups")
    c = await v.verify(tok(ENTRA, sub="p", oid=OID, scp="x", azp="w", _claim_names={"groups": "src1"}))
    assert v.roles(c) == [] and "应用角色" in c["roles_note"]
    assert v.roles(await v.verify(tok(ENTRA, sub="p", oid=OID, scp="x", azp="w", groups=["g1"]))) == ["g1"]


async def test_keycloak():
    v = verifier(KC)
    user = await v.verify(tok(KC, sub="u-1", azp="aigs-console", preferred_username="sun.lan", realm_access={"roles": ["offline_access", "secadmin"]}, resource_access={API: {"roles": ["operator"]}, "other": {"roles": ["superadmin"]}}))
    assert user["sub"] == "u-1" and not is_agent_token(user)
    assert v.console_roles(user) == ["offline_access", "secadmin", "operator"]  # 别的客户端上的角色不算
    # 服务账号的 sub 是内部编号，只能从用户名认出来
    svc = tok(KC, sub="5f0e", azp="cs-bot", client_id="cs-bot", preferred_username="service-account-cs-bot", realm_access={"roles": ["x"]})
    ident = await classify(v, "Bearer " + svc, "")
    assert (ident.path, ident.agent_client_id) == ("nhi", "cs-bot")
    # 员工改成类似的用户名，冒充不了别的客户端
    assert not is_agent_token(await v.verify(tok(KC, sub="u-2", azp="aigs-console", preferred_username="service-account-cs-bot")))
    # 指定了路径就只读那一处
    only = verifier(KC, roles_claim=f"resource_access.{API}.roles")
    assert only.roles(await only.verify(tok(KC, sub="u-1", realm_access={"roles": ["secadmin"]}, resource_access={API: {"roles": ["operator"]}}))) == ["operator"]


async def test_okta_and_generic():
    v = verifier(OKTA, roles_claim="groups")
    user = await v.verify(tok(OKTA, sub="sun@corp.example", uid="00u1", cid="0oa-web", groups=["secadmin"]))
    assert user["sub"] == "00u1" and v.roles(user) == ["secadmin"] and not is_agent_token(user)
    assert is_agent_token(await v.verify(tok(OKTA, sub="0oa-bot", cid="0oa-bot")))
    g = verifier("https://adfs.corp.example/adfs", user_claims="upn", roles_claim="https://corp.example/roles")
    c = await g.verify(tok("https://adfs.corp.example/adfs", sub="x", upn="sun@corp", **{"https://corp.example/roles": "secadmin"}))
    assert c["sub"] == "sun@corp" and g.roles(c) == ["secadmin"]


async def test_two_systems_side_by_side():
    v = verifier(f"{ENTRA},{KC}", kinds=",keycloak")
    a = await v.verify(tok(ENTRA, sub="p", oid=OID, scp="x", azp="w", roles=["secadmin"]))
    b = await v.verify(tok(KC, sub="u-1", realm_access={"roles": ["secadmin"]}))
    assert a["sub"] == OID and b["sub"] == "u-1@sso.corp.example/realms/corp" and v.console_roles(b) == []
    # 换一个以 Keycloak 为主的租户，编号跟着换
    v.configure({"id": "east", "issuers": [KC]})
    assert v.locate(b, KC)["sub"] == "u-1" and v.locate(a, ENTRA)["sub"].startswith(OID + "@")


def test_disabled_account_matches_any_id():
    ident = Identity(user_id=OID, user_claims={"sub": OID, "raw_sub": "pair-1", "upn": "Sun@corp"})
    assert {OID, "pair-1", "sun@corp"} <= ident.user_keys()


def test_tenant_list_does_not_need_a_session_in_each_tenant(demo):
    """只登录了主租户，也要看到自己能进的另一个租户；切过去时在那边走登录。"""
    st, _ = demo
    who, east = "he.super", lambda w, m, p, **k: httpx.request(m, st.url("control") + "/t/east" + p, headers={"authorization": "Bearer " + st.idp.user(w)}, trust_env=False, **k)
    ids = lambda b: [x["id"] for x in b.get("/api/tenants/mine", headers=PAGE).json()["items"]]  # noqa: E731
    b, _ = sign_in(st, who)
    assert ids(b) == ["main"]
    ask = east("lin.super", "POST", "/api/access/assignments", json={"user_id": who, "user_name": "何静", "role": "superadmin", "domains": None, "reason": "集团代管子公司权限"})
    assert ask.status_code == 200, ask.text
    assert east("tang.audit", "POST", f"/api/access/requests/{ask.json()['id']}/decision", json={"approve": True, "comment": "已核对"}).status_code == 200
    assert ids(b) == ["main", "east"]
    b2, r = sign_in(st, who, "/t/east")
    assert r.headers["location"] == st.url("control") + "/t/east/" and ids(b2) == ["main", "east"]
    aid = next(a["id"] for a in east("tang.audit", "GET", "/api/access").json()["assignments"] if a["user_id"] == who)
    assert east("lin.super", "POST", f"/api/access/assignments/{aid}/revoke", json={"reason": "代管结束"}).status_code == 200 and ids(b) == ["main"]


def test_keys_are_fetched_on_a_machine_that_just_booted(demo, monkeypatch):
    """开机头几秒 monotonic 还小于重取间隔，不能因此不去取公钥。"""
    st, _ = demo
    s = st.settings
    v = TokenVerifier(s.idp_issuers, s.idp_jwks_urls, s.idp_audience, s.roles_claim)
    monkeypatch.setattr(identity, "time", SimpleNamespace(monotonic=lambda: 1.5, time=time.time))
    assert asyncio.run(v._key(ISSUER, "demo"))
