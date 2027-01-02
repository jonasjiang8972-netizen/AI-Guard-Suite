"""飞书、钉钉、企业微信登录控制台，以及对接身份系统前的检查工具。"""
import json
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from aigs import idpcheck
from aigs.control import imlogin
from aigs.control.app import create_app
from aigs.settings import Settings

CB = "https://console.example/api/auth/callback"
PAGE = {"x-aigs-console": "1"}


def settings(tmp_path, kind, **kw):
    return Settings(service_token="s", hash_key="h" * 32, data_dir=str(tmp_path), db_url="", idp_issuers="", idp_jwks_urls="", console_url="https://console.example", console_dir="", demo_idp_url="",
                    oidc_client_id="cli", oidc_client_secret="sec", login_kind=kind, login_corp="corp-1", login_agent="1000002", login_roles='{"u-admin": "superadmin"}', siem_url="", **kw)


def fake(kind, who):
    """各家的接口。who 里放这次登录的人。"""
    seen = []

    def handle(r: httpx.Request):
        seen.append(r)
        path, q = r.url.path, dict(r.url.params)
        body = json.loads(r.content or b"{}")
        ok = lambda **x: httpx.Response(200, json=x)  # noqa: E731
        if path == "/open-apis/authen/v2/oauth/token":
            return ok(code=0, access_token="ut") if body["client_secret"] == "sec" and body["code"] == "good" and len(body["code_verifier"]) > 40 else ok(code=20003, error="invalid_grant")
        if path == "/open-apis/authen/v1/user_info":
            return ok(code=0, data={"name": "张三", "open_id": "ou_1", "tenant_key": who.get("corp", "corp-1"), **({"user_id": who["id"]} if who.get("id") else {})})
        if path == "/v1.0/oauth2/userAccessToken":
            return ok(accessToken="ut", corpId=who.get("corp", "corp-1")) if body["code"] == "good" else httpx.Response(400, json={"code": "invalidCode"})
        if path == "/v1.0/contact/users/me":
            return ok(nick="张三", unionId="un_1")
        if path == "/v1.0/oauth2/accessToken":
            return ok(accessToken="at")
        if path == "/topapi/user/getbyunionid":
            return ok(errcode=0, result={"userid": who["id"], "contact_type": who.get("type", 0)}) if who.get("id") else ok(errcode=60121, errmsg="找不到该用户")
        if path == "/cgi-bin/gettoken":
            return ok(errcode=0, access_token="at") if q == {"corpid": "corp-1", "corpsecret": "sec"} else ok(errcode=40001)
        if path == "/cgi-bin/auth/getuserinfo":
            return ok(errcode=0, userid=who["id"]) if who.get("id") and q["code"] == "good" else ok(errcode=0, openid="ox")
        if path == "/cgi-bin/user/get":
            return ok(errcode=0, name="张三", status=who.get("status", 1))
        raise AssertionError(r.url)
    return httpx.MockTransport(handle), seen


def sign_in(app, who, code="good", back=None):
    sso = app.apps["main"].state.sso
    sso.transport, seen = fake(sso.settings.login_kind, who)
    b = TestClient(app, base_url="https://console.example", follow_redirects=False)
    to = urlsplit(b.get("/api/auth/login", params={"next": "audit"}).headers["location"])
    q = {k: v[0] for k, v in parse_qs(to.query).items()}
    r = b.get("/api/auth/callback", params={"state": q["state"], sso.im.code_param: code, **(back or {})})
    return b, to, q, r, seen


@pytest.mark.parametrize("kind", ["feishu", "lark", "dingtalk", "wecom"])
def test_im_sign_in(tmp_path, kind):
    app = create_app(settings(tmp_path, kind))
    b, to, q, r, seen = sign_in(app, {"id": "u-admin"})
    assert to.hostname == {"feishu": "accounts.feishu.cn", "lark": "accounts.larksuite.com", "dingtalk": "login.dingtalk.com", "wecom": "login.work.weixin.qq.com"}[kind] and q["redirect_uri"] == CB
    assert "sec" not in to.query and r.headers["location"] == "https://console.example/#/audit"
    assert all(x.url.host.endswith({"feishu": "feishu.cn", "lark": "larksuite.com", "dingtalk": "dingtalk.com", "wecom": "qyapi.weixin.qq.com"}[kind]) for x in seen)
    me = b.get("/api/me", headers=PAGE).json()
    assert me["id"] == "u-admin" and me["name"] == "张三" and me["roles"] == ["superadmin"]
    meta = b.get("/api/meta", headers=PAGE).json()
    assert meta["sso"] and not meta["token"] and meta["sso_name"]
    assert b.post("/api/auth/logout", headers=PAGE).json() == {"url": ""} and b.get("/api/me", headers=PAGE).status_code == 401
    # 没写在配置里的人能登录，但没有管理角色
    b, *_ = sign_in(app, {"id": "u-2"})
    assert b.get("/api/me", headers=PAGE).json()["roles"] == [] and b.get("/api/assets", headers=PAGE).status_code == 403
    # 授权码不对、状态对不上
    assert "?login=" in sign_in(app, {"id": "u-admin"}, code="bad")[3].headers["location"]
    assert "?login=expired" in sign_in(app, {"id": "u-admin"}, back={"state": "x"})[3].headers["location"]


@pytest.mark.parametrize("kind,who,code", [
    ("feishu", {"id": "u-admin", "corp": "other"}, "tenant"), ("feishu", {}, "failed"), ("dingtalk", {"id": "u-admin", "corp": "other"}, "tenant"), ("dingtalk", {}, "tenant"),
    ("dingtalk", {"id": "u-admin", "type": 1}, "tenant"), ("wecom", {}, "tenant"), ("wecom", {"id": "u-admin", "status": 2}, "barred")])
def test_im_sign_in_refuses_outsiders(tmp_path, kind, who, code):
    b, _, _, r, _ = sign_in(create_app(settings(tmp_path, kind)), who)
    assert r.headers["location"].endswith(f"?login={code}") and b.get("/api/me", headers=PAGE).status_code == 401


def test_im_login_settings(tmp_path, monkeypatch):
    with pytest.raises(RuntimeError, match="AIGS_LOGIN_CORP"):
        imlogin.build(Settings(service_token="s", hash_key="h", login_kind="feishu"))
    with pytest.raises(RuntimeError, match="只能是"):
        imlogin.build(Settings(service_token="s", hash_key="h", login_kind="qq"))
    for bad in ("{", '{"a": "boss"}'):
        with pytest.raises(RuntimeError, match="AIGS_LOGIN_ROLES"):
            imlogin.roles(Settings(service_token="s", hash_key="h", login_roles=bad))
    s = settings(tmp_path, "feishu", login_user_field="email,user_id")
    assert imlogin.build(s).fields == "email,user_id"
    # 子公司不沿用集团的应用，配了自己的才能用
    sub = s.for_tenant("sub-a")
    assert sub.login_kind == "oidc" and not sub.oidc_client_id and not sub.login_corp
    for k, v in {"KIND": "wecom", "CORP": "corp-2", "AGENT": "7"}.items():
        monkeypatch.setenv(f"AIGS_LOGIN_{k}_SUB_A", v)
    monkeypatch.setenv("AIGS_OIDC_CLIENT_SECRET_SUB_A", "sec2")
    assert imlogin.build(s.for_tenant("sub-a")).issuer == "wecom:corp-2"


LINE = "https://auth.worksmobile.com"
META = {"issuer": LINE, "authorization_endpoint": f"{LINE}/oauth2/v2.0/authorize", "token_endpoint": f"{LINE}/oauth2/v2.0/token", "jwks_uri": f"{LINE}/oauth2/v2.0/certs",
        "id_token_signing_alg_values_supported": ["RS256"], "token_endpoint_auth_methods_supported": ["client_secret_post"], "response_types_supported": ["code"]}


def test_idpcheck(tmp_path, capsys):
    """LINE WORKS 的签发方对所有企业都一样，配置地址里才有企业编号。"""
    url = f"{LINE}/12345/.well-known/openid-configuration"
    net = httpx.MockTransport(lambda r: httpx.Response(200, json=META) if str(r.url) == url else httpx.Response(404))
    assert idpcheck.main([LINE, "--discovery", url], net) == 0
    out = capsys.readouterr().out
    assert f"AIGS_OIDC_DISCOVERY_URL={url}" in out and "[不行]" not in out
    assert idpcheck.main([LINE], net) == 1 and "没有标准 OIDC" in capsys.readouterr().out
    f = tmp_path / "t"
    f.write_text(jwt.encode({"iss": LINE, "sub": "u1", "aud": "aigs", "exp": time.time() + 9, "secret_note": "VALUE"}, "k" * 32))
    assert idpcheck.main([LINE, "--discovery", url, "--token-file", str(f), "--agent-token-file", str(f)], net) == 1
    out = capsys.readouterr().out
    assert "没有读到角色" in out and "这是员工的令牌，不是 Agent 自己的" in out and "VALUE" not in out and "secret_note" in out
    f.write_text("opaque-token")
    assert idpcheck.main([LINE, "--discovery", url, "--token-file", str(f)], net) == 1 and "不是 JWT" in capsys.readouterr().out
    assert [x for x, _ in idpcheck.check_meta(LINE, {**META, "issuer": "x", "code_challenge_methods_supported": ["plain"]}, False)].count("bad") == 2
