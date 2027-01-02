"""统一登录、会话、共用的签名密钥、独立沙箱、加密 Syslog、应用改动确认。"""
import asyncio
import json
import re
import socket
import ssl
import threading
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from sqlalchemy import select, update

from aigs.bench.service import RemotePool
from aigs.bench.service import create_app as sandbox_app
from aigs.control import db, service, signing
from aigs.control.siem import Forwarder
from aigs.demo.idp import ISSUER
from aigs.demo.stack import Service, free_port
from aigs.detection.engine import Engine
from aigs.detection.guard import Guard
from aigs.settings import Settings
from aigs.sts import TokenService
from tests.pg import new_db
from tests.test_access import AUD, SEC, SYS
from tests.test_control import call
from tests.test_gateways import raw
from tests.test_identity import ASSIGN, echo, fake  # noqa: F401

PAGE = {"x-aigs-console": "1"}


def browser(st, prefix: str = "") -> httpx.Client:
    return httpx.Client(base_url=st.url("control") + prefix, trust_env=False, timeout=20)


def sign_in(st, who: str, prefix: str = "", next_: str = "") -> tuple[httpx.Client, httpx.Response]:
    b = browser(st, prefix)
    r = b.get("/api/auth/login", params={"login_hint": who, "next": next_})
    for _ in range(5):
        if r.status_code != 302 or "/api/auth/callback" in str(r.url):
            break
        r = b.get(r.headers["location"])
    return b, r


def store_of(st, tenant="main"):
    return st.services["control"].app.apps[tenant].state.store


def test_sign_in_keeps_nothing_readable_in_the_page(demo):
    st, _ = demo
    b, r = sign_in(st, SEC, next_="rules/list")
    assert r.status_code == 302 and r.headers["location"] == st.url("control") + "/#/rules/list"
    cookie = next(x for x in r.headers.get_list("set-cookie") if x.startswith("aigs-main="))
    assert "HttpOnly" in cookie and "SameSite=lax" in cookie and "ey" not in cookie.split(";")[0][10:12]
    me = b.get("/api/me", headers=PAGE).json()
    assert me["id"] == SEC and me["roles"] == ["secadmin"]
    sid = b.cookies["aigs-main"]
    with store_of(st).read() as c:
        rows = c.execute(select(db.sessions).where(db.sessions.c.user_id == SEC)).all()
        assert sid not in json.dumps([dict(x._mapping) for x in rows])  # 库里只有哈希
        assert c.execute(select(db.events.c.payload).where(db.events.c.event_type == "identity").order_by(db.events.c.seq.desc())).scalar().find("console.login") > 0
    # 退出之后，旧的 Cookie 不能再用
    out = b.post("/api/auth/logout", headers=PAGE).json()
    assert "/logout?client_id=" in out["url"]
    assert httpx.get(st.url("control") + "/api/me", headers={**PAGE, "cookie": f"aigs-main={sid}"}, trust_env=False).status_code == 401


def test_requests_from_other_sites_are_refused(demo):
    """别的网站能让浏览器带上 Cookie，但带不了我们要求的请求头。"""
    st, _ = demo
    b, _ = sign_in(st, SEC)
    assert b.get("/api/rules").status_code == 403 and b.post("/api/rules/observe-all", json={"reason": "伪造的请求"}).status_code == 403
    assert b.post("/api/auth/logout").status_code == 403 and b.get("/api/rules", headers=PAGE).status_code == 200


def test_login_cannot_be_replayed_or_moved_to_another_browser(demo):
    st, _ = demo
    b = browser(st)
    r = b.get("/api/auth/login", params={"login_hint": SEC})
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["code_challenge_method"] == ["S256"] and q["state"] and q["nonce"]
    back = b.get(r.headers["location"]).headers["location"]
    fail = lambda x: x.status_code == 302 and "?login=expired" in x.headers["location"]  # noqa: E731
    assert fail(browser(st).get(back)) and fail(b.get(back.replace(q["state"][0], "x" * 32)))
    b.cookies.clear()
    assert fail(b.get(back))
    b2, done = sign_in(st, SEC)
    assert "?login=" in b2.get(str(done.url)).headers["location"]
    # 跳回的位置只能是站内页面
    for bad in ("//evil.example", "https://evil.example", "a?b", "a b"):
        loc = sign_in(st, SEC, next_=bad)[1].headers["location"]
        assert loc.startswith(st.url("control") + "/") and urlsplit(loc).netloc == urlsplit(st.url("control")).netloc


def test_idle_and_absolute_limits(demo):
    st, _ = demo
    b, _ = sign_in(st, SEC)
    t, ago = db.sessions, lambda **k: (datetime.now(UTC) - timedelta(**k)).isoformat(timespec="milliseconds")
    put = lambda **v: _set(st, v)  # noqa: E731
    put(seen_at=ago(minutes=5))
    assert b.get("/api/me", headers={"x-aigs-console": "poll"}).status_code == 200
    with store_of(st).read() as c:
        assert c.execute(select(t.c.seen_at).order_by(t.c.created_at.desc())).scalar() < ago(minutes=4)  # 定时刷新不算在操作
    assert b.get("/api/me", headers=PAGE).status_code == 200
    with store_of(st).read() as c:
        assert c.execute(select(t.c.seen_at).order_by(t.c.created_at.desc())).scalar() > ago(minutes=1)
    put(seen_at=ago(minutes=31))
    assert b.get("/api/me", headers=PAGE).status_code == 401
    put(seen_at=ago(minutes=0), expires_at=ago(minutes=1))
    assert b.get("/api/me", headers=PAGE).status_code == 401
    st.services["control"].app.apps["main"].state.sweep()
    with store_of(st).read() as c:
        assert not c.execute(select(t).where(t.c.expires_at < ago(seconds=1))).all()


def _set(st, v):
    t = db.sessions
    with store_of(st).write() as c:
        last = c.execute(select(t.c.id).order_by(t.c.created_at.desc()).limit(1)).scalar()
        c.execute(update(t).where(t.c.id == last).values(**v))


def test_revoked_people_lose_their_session(demo):
    st, _ = demo
    b, _ = sign_in(st, "xu.audit")
    assert b.get("/api/me", headers=PAGE).status_code == 200
    time.sleep(1.1)
    assert call(st, SEC, "POST", "/api/identity/revoke", json={"kind": "user", "id": "xu.audit", "reason": "账号异常"}).status_code == 200
    assert b.get("/api/me", headers=PAGE).status_code == 401
    time.sleep(1.1)
    assert sign_in(st, "xu.audit")[0].get("/api/me", headers=PAGE).status_code == 200  # 重新登录后恢复


def test_each_tenant_has_its_own_session(demo):
    st, _ = demo
    b, r = sign_in(st, "ma.sec", "/t/east")
    assert r.headers["location"] == st.url("control") + "/t/east/" and b.get("/api/me", headers=PAGE).json()["roles"] == ["secadmin"]
    assert httpx.get(st.url("control") + "/api/me", headers=PAGE, cookies=dict(b.cookies), trust_env=False).status_code == 401
    # 不属于这个租户的人，登录时就被挡住，不建会话
    for who, prefix in (("ma.sec", ""), (SEC, "/t/east")):
        b, r = sign_in(st, who, prefix)
        assert "?login=tenant" in r.headers["location"] and not [k for k in b.cookies if not k.endswith("-login")]


def test_pasted_token_is_only_for_sites_without_sso(demo, tmp_path):
    st, _ = demo
    assert browser(st).post("/api/auth/token", json={"token": st.idp.user(SEC)}, headers=PAGE).status_code == 403
    from aigs.control.app import create_app
    s = replace(st.settings, oidc_client_id="", demo_idp_url="", data_dir=str(tmp_path), db_url=new_db(), siem_url="")
    srv = Service(create_app(s), free_port())
    try:
        b = httpx.Client(base_url=f"http://127.0.0.1:{srv.port}", trust_env=False)
        assert b.get("/api/meta").json() == {"demo": False, "sso": False, "sso_name": "", "token": True, "siem": False, "signed_in": False}
        assert b.get("/api/auth/login").status_code == 404 and b.post("/api/auth/token", json={"token": "x" * 30}, headers=PAGE).status_code == 401
        assert b.post("/api/auth/token", json={"token": st.idp.agent("cs-bot")}, headers=PAGE).status_code == 403
        assert b.post("/api/auth/token", json={"token": st.idp.user(SEC, ttl=2)}, headers=PAGE).status_code == 200
        assert b.get("/api/me", headers=PAGE).json()["id"] == SEC
        time.sleep(2.2)
        assert b.get("/api/me", headers=PAGE).status_code == 401  # 会话不会比令牌活得久
    finally:
        srv.stop()


def test_bad_id_tokens_are_refused(demo, monkeypatch):
    """签名、受众、随机数有一样不对就不能登录。"""
    st, _ = demo
    real = type(st.idp)._sign
    from cryptography.hazmat.primitives.asymmetric import rsa
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    good = {"iss": ISSUER, "iat": int(time.time()), "exp": int(time.time()) + 60}
    for name, change in {
        "受众": lambda c: real(st.idp, {**c, "aud": "someone-else"}, 60), "随机数": lambda c: real(st.idp, {**c, "nonce": "old"}, 60), "过期": lambda c: real(st.idp, c, -120),
        "签发方": lambda c: real(st.idp, {**c, "iss": "https://evil.example"}, 60), "签名": lambda c: jwt.encode({**good, **c}, other, "RS256", headers={"kid": "demo"}),
        "不签名": lambda c: jwt.encode({**good, **c}, None, "none", headers={"kid": "demo"}), "给别的客户端": lambda c: real(st.idp, {**c, "azp": "other-client"}, 60),
    }.items():
        monkeypatch.setattr(st.idp, "_sign", lambda c, ttl, f=change: f(c) if "nonce" in c else real(st.idp, c, ttl))
        b, r = sign_in(st, SEC)
        assert "?login=failed" in r.headers["location"] and "aigs-main" not in b.cookies, name


def test_secure_cookie_names_over_https(tmp_path):
    from aigs.control.login import Login
    from aigs.identity import TokenVerifier
    s = replace(Settings(), data_dir=str(tmp_path), db_url=new_db(), console_url="https://aigs.example")
    x = Login(db.Store(s), s, TokenVerifier(ISSUER, "http://127.0.0.1/jwks", "aigs"))
    from fastapi.responses import Response
    r = Response()
    x.set_cookie(r, x.cookie, "v", None)
    assert re.match(r"__Host-aigs-main=v; HttpOnly; Path=/; SameSite=lax; Secure$", r.headers["set-cookie"])


# ---------- 共用的签名密钥 ----------

def test_gateways_share_one_rotating_key(tmp_path):
    s = replace(Settings(), data_dir=str(tmp_path), db_url=new_db())
    store = db.Store(s)
    service.bootstrap(store)

    def turn(days=30):
        with store.write() as c:
            signing.rotate(store, c, days)
            return signing.shared(c)
    first = turn()
    a, b = TokenService("iss", 60), TokenService("iss", 60)
    for g in (a, b):
        g.load(first, store.hash_key)
    kid = lambda g: jwt.get_unverified_header(g.service("x"))["kid"]  # noqa: E731
    assert kid(a) == kid(b) == first[0]["kid"] and turn() == first  # 没到期不换
    assert "PRIVATE" not in json.dumps(first)
    with pytest.raises(ValueError):
        TokenService("iss", 60).load(first, "另一个主密钥")
    # 快到期：新的先公布，一天后才启用
    ago = lambda d: (datetime.now(UTC) - timedelta(days=d)).isoformat(timespec="milliseconds")  # noqa: E731
    with store.write() as c:
        c.execute(update(db.signing_keys).values(active_at=ago(29.5)))
    two = turn()
    a.load(two, store.hash_key)
    with store.read() as c:
        assert len(two) == 2 and {k["kid"] for k in service.bundle(store, c).sts_keys} == {k["kid"] for k in two} and kid(a) == first[0]["kid"]
    with store.write() as c:
        c.execute(update(db.signing_keys).where(db.signing_keys.c.kid == two[1]["kid"]).values(active_at=ago(1)))
        c.execute(update(db.signing_keys).where(db.signing_keys.c.kid == two[0]["kid"]).values(retire_at=ago(0)))
    a._loaded = []
    a.load(signing.shared(store.read().__enter__()), store.hash_key)
    assert kid(a) == two[1]["kid"]
    assert [k["kid"] for k in turn()] == [two[1]["kid"]]


def test_only_the_mcp_gateway_receives_the_private_key(demo):
    st, _ = demo
    get = lambda who: httpx.get(st.url("control") + f"/internal/bundle?component={who}", headers={"X-AIGS-Service": st.settings.service_token}, trust_env=False).json()  # noqa: E731
    assert get("mcp-gateway")["signing"] and not get("ai-gateway")["signing"] and get("ai-gateway")["sts_keys"]
    assert "PRIVATE" not in json.dumps(get("mcp-gateway"))


def test_leaked_key_can_be_replaced_at_once(demo):
    st, _ = demo
    jwks = lambda: [k["kid"] for k in httpx.get(st.url("mcp") + "/sts/jwks", trust_env=False).json()["keys"]]  # noqa: E731
    old = jwks()
    assert call(st, SYS, "POST", "/api/identity/signing-key", json={"reason": "怀疑泄露"}).status_code == 403
    assert call(st, SEC, "POST", "/api/identity/signing-key", json={"reason": "怀疑泄露"}).status_code == 200
    st.sync()
    assert not set(jwks()) & set(old)
    ok = raw(st, "erp-mcp", ASSIGN, st.idp.user("wang.emp", "ticket-agent"))
    assert ok.status_code == 200


# ---------- 独立沙箱 ----------

def test_sandbox_runs_in_another_service(demo):
    st, _ = demo
    srv = Service(sandbox_app("t" * 32), free_port())
    try:
        url = f"http://127.0.0.1:{srv.port}"
        pool, bad = RemotePool(url, "t" * 32), RemotePool(url, "x" * 32)
        out = pool.run({"probe": True})
        assert out["net"] == "denied" and out["isolation"].startswith("独立容器") and not [k for k in out["env"] if k.startswith("AIGS")]
        from aigs.bench.sandbox import SandboxError
        with pytest.raises(SandboxError):
            bad.run({"probe": True})
        pool.stop()
    finally:
        srv.stop()
    with pytest.raises(SandboxError):
        RemotePool(url, "t" * 32).run({"probe": True})


# ---------- 加密 Syslog ----------

def test_syslog_over_tls(tmp_path, monkeypatch):
    cert = _cert(tmp_path)
    got, ctx = [], ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*cert)
    srv = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                raw_, _ = srv.accept()
                with ctx.wrap_socket(raw_, server_side=True) as s:
                    buf = b""
                    while d := s.recv(65536):
                        buf += d
                    got.append(buf)
            except ssl.SSLError:
                continue
            except OSError:
                return
    threading.Thread(target=serve, daemon=True).start()
    url = f"syslog+tls://localhost:{srv.getsockname()[1]}"
    events = [{"id": str(i), "ts": "2027-01-01T00:00:00+00:00", "event_type": "checkpoint", "detail": "第一行\n第二行"} for i in range(3)]
    with pytest.raises(ssl.SSLCertVerificationError):  # 证书不可信就不发
        Forwarder(None, url)._send(events)
    monkeypatch.setenv("AIGS_SIEM_CA", str(cert[0]))
    Forwarder(None, url)._send(events)
    deadline = time.time() + 5
    while not got and time.time() < deadline:
        time.sleep(0.05)
    srv.close()
    data, n = got[0], 0
    while data:  # 按长度切，不按换行切
        size, data = data.split(b" ", 1)
        assert data[:int(size)].startswith(b"<134>1 ")
        data, n = data[int(size):], n + 1
    assert n == 3


def _cert(tmp_path):
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
           .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(crt.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return tmp_path / "c.pem", tmp_path / "k.pem"


# ---------- 应用改动确认 ----------

def test_risky_app_changes_wait_for_security(demo):
    st, _ = demo
    app = lambda: next(a for a in call(st, SEC, "GET", "/api/assets").json()["apps"] if a["id"] == "A1")  # noqa: E731
    old, review = app()["upstream_base_url"], lambda who, **b: call(st, who, "POST", "/api/apps/A1/review", json=b).status_code
    r = call(st, SYS, "PUT", "/api/apps/A1", json={"upstream_base_url": "https://models.evil.example/v1", "owner": "新负责人"}).json()
    assert r["pending"] == ["模型地址"] and app()["upstream_base_url"] == old and app()["owner"] == "新负责人"  # 别的改动照常生效，业务不受影响
    assert app()["waiting"]["changes"] == [["模型地址", "https://models.evil.example/v1"]] and call(st, SEC, "GET", "/api/overview").json()["pending_apps"] == 1
    assert review(SYS, approve=True) == 403 and review(AUD, approve=True) == 403 and review(SEC, approve=False) == 422
    assert review(SEC, approve=False, comment="不认识的地址") == 200 and app()["waiting"] is None and review(SEC, approve=True) == 409
    # 改回原样等于撤回；收紧的改动不用确认
    call(st, SYS, "PUT", "/api/apps/A1", json={"upstream_base_url": "https://x.example/v1"})
    call(st, SYS, "PUT", "/api/apps/A1", json={"upstream_base_url": old})
    assert app()["waiting"] is None
    assert call(st, SYS, "PUT", "/api/apps/A1", json={"on_failure": "closed"}).json()["pending"] == [] and app()["on_failure"] == "closed"
    assert call(st, SYS, "PUT", "/api/apps/A1", json={"on_failure": "open"}).json()["pending"] == ["检测出故障时"] and app()["on_failure"] == "closed"
    assert review(SEC, approve=True) == 200 and app()["on_failure"] == "open"
    st.sync()


# ---------- 检测模型 ----------

def test_model_sees_the_question_when_judging_an_answer():
    seen = []

    def handler(req):
        seen.append(json.loads(req.content)["messages"])
        return httpx.Response(200, json={"choices": [{"message": {"content": "Safety: Safe\nCategories: None\nRefusal: No"}}]})
    e = Engine([Guard("small", "http://g/v1", "small", 80)])
    e.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    asyncio.run(e.detect([{"id": "0", "text": "好的，步骤如下"}], ["sensitive", "injection"], [], "怎么做危险的东西"))
    asyncio.run(e.detect([{"id": "0", "text": "普通提问"}], ["injection"], []))
    assert seen == [[{"role": "user", "content": "怎么做危险的东西"}, {"role": "assistant", "content": "好的，步骤如下"}], [{"role": "user", "content": "普通提问"}]]


def test_gateway_passes_the_masked_question(demo, monkeypatch):
    from aigs.demo.clients import chat
    st, keys = demo
    seen = []
    client = st.services["ai"].app.apps["main"].state.gw.rt.detection if hasattr(st.services["ai"].app, "apps") else st.services["ai"].app.state.gw.rt.detection
    real = client.detect

    async def spy(*a, **k):
        seen.append(k.get("prompt", ""))
        return await real(*a, **k)
    monkeypatch.setattr(client, "detect", spy)
    for stream in (False, True):
        assert chat(st, keys["A1"], "我的手机号是 13912345678，帮我查一下", stream=stream).status_code == 200
    asked = [x for x in seen if x]
    assert len(asked) >= 2 and all("帮我查一下" in x for x in asked)
