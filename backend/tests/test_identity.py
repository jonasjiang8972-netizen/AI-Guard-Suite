"""身份与凭据：令牌交换、吊销、保险箱取用与回收、盘点和扫描（FR-15、FR-16、FR-20）。"""
import asyncio
import json
import re
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import jwt
import pytest
from sqlalchemy import insert, select, update

from aigs.control import db, nhi, service
from aigs.credentials import CredentialError, Credentials, parse_ref
from aigs.demo.scenarios import events
from aigs.demo.upstreams import DemoVault
from aigs.gateway.runtime import Runtime
from aigs.policy.models import Connector, Server
from aigs.settings import Settings
from tests.test_control import call, make_store
from tests.test_gateways import echo, fake, raw  # noqa: F401

ASSIGN = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ticket.assign", "arguments": {"ticketId": "T", "assignee": "x"}}}
READ = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mail.read", "arguments": {"mailId": "M-1"}}}
MAIL_REF = "vault:corp-vault/mail-service#api_key"


def text_of(r) -> str:
    return r.json()["result"]["content"][0]["text"]


def failed(r) -> bool:
    return bool(r.json()["result"].get("isError"))


@pytest.fixture
def scim(demo):
    st, _ = demo
    with httpx.Client(base_url=st.url("control") + "/scim/v2", headers={"Authorization": f"Bearer {st.settings.scim_token}"}, trust_env=False) as h:
        yield h


# ---------- 令牌交换 ----------

def test_list_only_token_cannot_call_tools(demo):
    st, _ = demo
    token = st.services["mcp"].app.state.gw.rt.sts.service(st.mcp_upstream("erp-mcp"))
    h = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    r = httpx.post(st.mcp_upstream("erp-mcp"), json=ASSIGN, headers=h, trust_env=False)
    assert r.status_code == 403
    assert httpx.post(st.mcp_upstream("erp-mcp"), json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=h, trust_env=False).status_code != 403


def test_gateway_renews_its_public_key(tmp_path):
    """控制面会清掉 7 天没续期的公钥，在用的网关要自己定期续。"""
    seen = []

    async def handler(req):
        seen.append(req.url.path)
        return httpx.Response(200, json={})

    async def go():
        rt = Runtime("mcp-gateway", Settings(data_dir=str(tmp_path)), control_transport=httpx.MockTransport(handler))
        await rt.register_key()
        rt.policy.bundle.sts_keys = [rt.sts.jwk]
        await rt.register_key()
        assert len(seen) == 1
        rt.sts_registered -= 3601
        await rt.register_key()
        assert len(seen) == 2

    asyncio.run(go())


def test_exchange_carries_delegation_and_is_bound_to_one_backend(demo):
    st, _ = demo
    user = st.idp.user("wang.emp", "ticket-agent")
    assert not failed(raw(st, "erp-mcp", ASSIGN, user))
    got = st.state.erp_audit[-1]
    assert (got["sub"], got["act"], got["scope"]) == ("wang.emp", "ticket-agent", "tools:call:ticket.assign") and got["token"] != user
    keys = httpx.get(st.url("mcp") + "/sts/jwks", trust_env=False).json()["keys"]
    assert all("d" not in k for k in keys)
    kid = jwt.get_unverified_header(got["token"])["kid"]
    key = jwt.PyJWK(next(k for k in keys if k["kid"] == kid)).key
    claims = jwt.decode(got["token"], key, algorithms=["ES256"], audience=st.mcp_upstream("erp-mcp"))
    assert claims["exp"] - claims["iat"] == st.settings.sts_ttl_seconds and "roles" not in claims
    with pytest.raises(jwt.InvalidAudienceError):
        jwt.decode(got["token"], key, algorithms=["ES256"], audience=st.mcp_upstream("db-mcp"))
    # 子令牌不能反过来当员工令牌用
    assert raw(st, "erp-mcp", ASSIGN, got["token"]).status_code == 401


def test_user_without_role_denied_before_exchange(demo):
    st, _ = demo
    n = len(st.state.erp_audit)
    assert failed(raw(st, "erp-mcp", ASSIGN, st.idp.user("chen.emp", "ticket-agent"))) and len(st.state.erp_audit) == n


def test_control_plane_key_is_published_by_gateway(demo):
    """控制面自己签的令牌（读工具清单用），后端要能从网关取到公钥来校验。"""
    st, _ = demo
    assert call(st, "qian.sys", "POST", "/api/servers/erp-mcp/discover").status_code == 200
    assert len(httpx.get(st.url("mcp") + "/sts/jwks", trust_env=False).json()["keys"]) == 1  # 网关和控制面共用一把


def test_exchange_and_vault_keep_working_without_control_plane(demo):
    st, _ = demo
    st.services["control"].stop()
    try:
        assert not failed(raw(st, "erp-mcp", ASSIGN, st.idp.user("wang.emp", "ticket-agent")))
        assert not failed(raw(st, "mail-mcp", READ, st.idp.user("wang.emp", "ticket-agent")))
    finally:
        st.services["control"].start()
    st.sync()


def test_private_key_never_accepted_or_stored(demo):
    st, _ = demo
    h = {"X-AIGS-Service": st.settings.service_token}
    bad = {"kty": "EC", "kid": "x", "crv": "P-256", "x": "a", "y": "b", "d": "private"}
    assert httpx.post(st.url("control") + "/internal/sts-keys", json=bad, headers=h, trust_env=False).status_code == 422


# ---------- 吊销 ----------

def test_revoke_user_kills_old_tokens_everywhere_but_not_new_login(demo):
    st, keys = demo
    old = st.idp.user("chen.emp", "ticket-agent")
    weather = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "weather.get", "arguments": {"city": "东京"}}}
    assert raw(st, "weather-mcp", weather, old).status_code == 200
    for _ in range(40):  # 审计记录每隔一小会儿才送到控制面
        if call(st, "sun.sec", "GET", "/api/identity/impact?kind=user&id=chen.emp").json()["tasks"]:
            break
        time.sleep(0.2)
    else:
        raise AssertionError("吊销前没有列出正在用的任务")
    assert call(st, "sun.sec", "POST", "/api/identity/revoke", json={"kind": "user", "id": "chen.emp", "reason": "令牌可能泄露"}).status_code == 200
    st.sync()
    r = raw(st, "weather-mcp", weather, old)
    assert failed(r) and "吊销" not in text_of(r)
    ai = httpx.post(st.url("ai") + "/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "你好"}]}, trust_env=False,
                    headers={"authorization": f"Bearer {keys['A3']}", "x-aigs-user-token": old})
    assert ai.status_code == 401
    assert httpx.get(st.url("control") + "/api/me", headers={"authorization": f"Bearer {old}"}, trust_env=False).status_code == 401
    time.sleep(1.1)
    new = st.idp.user("chen.emp", "ticket-agent")
    assert httpx.get(st.url("control") + "/api/me", headers={"authorization": f"Bearer {new}"}, trust_env=False).status_code == 200
    assert raw(st, "weather-mcp", weather, new).status_code == 200


def test_revoke_agent(demo):
    st, _ = demo
    old = st.idp.agent("night-batch")
    assert not failed(raw(st, token=old))
    call(st, "sun.sec", "POST", "/api/identity/revoke", json={"kind": "agent", "id": "night-batch", "reason": "怀疑泄露"})
    st.sync()
    assert failed(raw(st, token=old))
    time.sleep(1.1)
    assert not failed(raw(st, token=st.idp.agent("night-batch")))


def test_revoke_cancels_pending_confirmation(demo):
    st, _ = demo
    send = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "mail.send", "arguments": {"to": "a@outside-mail.example", "subject": "s", "body": "b"}}}
    r = raw(st, "mail-mcp", send, st.idp.user("wang.emp", "ticket-agent")).json()["result"]
    cid = r["_meta"]["aigs/confirmation"]["id"]
    out = call(st, "sun.sec", "POST", "/api/identity/revoke", json={"kind": "user", "id": "wang.emp", "reason": "测试"}).json()
    assert out["cancelled"] >= 1
    time.sleep(1.1)
    assert call(st, "wang.emp", "POST", f"/api/confirmations/{cid}/decision", json={"approve": True}).status_code == 409
    st.sync()


# ---------- SCIM ----------

def test_scim_disable_enable_and_delete(demo, scim):
    st, _ = demo
    u = scim.post("/Users", json={"userName": "Chen.Emp", "externalId": "x-77", "active": True, "emails": [{"value": "chen@hengyuan.example"}]})
    assert u.status_code == 201
    uid = u.json()["id"]
    assert scim.post("/Users", json={"userName": "chen.emp"}).status_code == 409
    assert scim.get('/Users?filter=userName eq "chen.emp"').json()["totalResults"] == 1
    assert scim.get('/Users?filter=userName co "chen"').status_code == 400
    me = lambda: call(st, "chen.emp", "GET", "/api/me").status_code  # noqa: E731
    assert me() == 200
    # Entra ID 的写法：首字母大写的操作名、字符串形式的布尔值
    scim.patch(f"/Users/{uid}", json={"Operations": [{"op": "Replace", "path": "active", "value": "False"}]})
    assert me() == 401
    # 整体替换时没提 active，不能把禁用的人恢复
    scim.put(f"/Users/{uid}", json={"userName": "chen.emp", "displayName": "陈默"})
    assert me() == 401
    # Okta 的写法：没有 path，值是对象
    scim.patch(f"/Users/{uid}", json={"Operations": [{"op": "replace", "value": {"active": True}}]})
    assert me() == 200
    assert scim.delete(f"/Users/{uid}").status_code == 204
    assert me() == 401 and scim.get(f"/Users/{uid}").status_code == 404
    # 同一个登录名又分给了在职的人
    again = scim.post("/Users", json={"userName": "chen.emp", "active": True}).json()
    assert me() == 200
    scim.patch(f"/Users/{again['id']}", json={"Operations": [{"op": "replace", "path": "displayName", "value": "新人"}]})
    assert me() == 200


def test_scim_needs_token(demo):
    st, _ = demo
    url = st.url("control") + "/scim/v2/Users"
    assert httpx.get(url, trust_env=False).status_code == 401
    assert httpx.post(url, json={}, headers={"authorization": f"Bearer {st.idp.user('sun.sec')}"}, trust_env=False).status_code == 401


def test_disabled_by_email_match(demo, tmp_path):
    store = make_store(tmp_path)
    with store.write() as c:
        nhi.scim_save(store, c, None, {"userName": "a", "emails": [{"value": "A@x.example"}], "active": False})
        assert nhi.disabled_users(c) == ["a", "a@x.example"]


# ---------- 保险箱 ----------

def cred(st, ref=MAIL_REF):
    return next(x for x in call(st, "sun.sec", "GET", "/api/identity").json()["credentials"] if x["ref"] == ref)


def read_mail(st):
    return raw(st, "mail-mcp", READ, st.idp.user("wang.emp", "ticket-agent"))


def test_rotation_in_vault_takes_effect_without_restart(demo):
    st, _ = demo
    time.sleep(1.1)
    assert not failed(read_mail(st))
    st.vault.put("aigs/mail-service", api_key="rotated-key-0002")
    assert not failed(read_mail(st)) and st.state.mail_auth[-1] == "rotated-key-0002"
    before = cred(st)
    call(st, "sun.sec", "POST", f"/api/credentials/{before['id']}/check")
    after = cred(st)
    assert after["fingerprint"] != before["fingerprint"] and "已轮换" in after["log"][0]["text"]


def test_secret_value_never_written_anywhere(demo):
    st, _ = demo
    value = st.vault.data["aigs/mail-service"][-1]["fields"]["api_key"]
    read_mail(st)
    call(st, "sun.sec", "POST", f"/api/credentials/{cred(st)['id']}/check")
    time.sleep(0.8)
    assert value not in call(st, "sun.sec", "GET", "/api/identity").text
    for f in Path(st.settings.data_dir).rglob("*"):
        if f.is_file():
            assert value.encode() not in f.read_bytes(), f


def test_vault_down_blocks_call_and_hides_reason(demo):
    st, _ = demo
    st.vault.down = True
    trace = "e1" * 16
    try:
        r = raw(st, "mail-mcp", READ, st.idp.user("wang.emp", "ticket-agent"), traceparent=f"00-{trace}-00f067aa0ba902b7-01")
    finally:
        st.vault.down = False
    assert failed(r) and "vault" not in text_of(r) and "凭据" in text_of(r)
    assert any("取不到值" in (e.get("detail") or "") and e["effect"] == "blocked" for e in events(st, trace))


def test_recycle_flow(demo):
    st, _ = demo
    cid = cred(st)["id"]
    url = f"/api/credentials/{cid}"
    call(st, "sun.sec", "POST", url + "/check")
    assert call(st, "qian.sys", "POST", url + "/recycle", json={"reason": "泄露"}).status_code == 403
    assert call(st, "sun.sec", "POST", url + "/recycle", json={"reason": "怀疑泄露"}).status_code == 200
    st.sync()
    assert failed(read_mail(st))  # 停用后网关立即不再取用
    assert call(st, "sun.sec", "POST", url + "/check").json()["verified"] == "still"
    assert call(st, "sun.sec", "POST", url + "/confirm", json={"reuse": True}).status_code == 409
    # 保险箱里出了新版本，但值没变：不算轮换过
    now = st.vault.data["aigs/mail-service"][-1]["fields"]
    st.vault.put("aigs/mail-service", **now, note="改了别的字段")
    assert call(st, "sun.sec", "POST", url + "/check").json()["verified"] == "still"
    st.vault.put("aigs/mail-service", api_key="rotated-key-0003")
    assert call(st, "sun.sec", "POST", url + "/check").json()["verified"] == "rotated"
    assert call(st, "sun.sec", "POST", url + "/confirm", json={"reuse": True}).status_code == 200
    st.sync()
    assert not failed(read_mail(st)) and cred(st)["status"] == "active"
    assert any("系统已核实换成新值" in x["text"] for x in cred(st)["log"])


def test_retire_agent_recycles_only_its_own_credentials(demo):
    st, _ = demo
    st.vault.put("aigs/bot-only", key="only-for-this-bot")
    body = {"name": "临时 Agent", "client_id": "tmp-bot", "owner": "", "credentials": {"db-mcp": "vault:corp-vault/bot-only#key", "mail-mcp": MAIL_REF}}
    assert call(st, "qian.sys", "PUT", "/api/agents/tmp-bot", json=body).status_code == 200
    assert [x["ref"] for x in call(st, "sun.sec", "GET", "/api/identity/impact?kind=agent&id=tmp-bot").json()["credentials"]] == ["vault:corp-vault/bot-only#key"]
    assert call(st, "sun.sec", "POST", "/api/agents/tmp-bot/retire", json={"reason": "不用了"}).json() == {"credentials": 1}
    own = cred(st, "vault:corp-vault/bot-only#key")
    assert own["status"] == "recycling" and cred(st)["status"] == "active"
    st.vault.delete("aigs/bot-only")
    assert call(st, "sun.sec", "POST", f"/api/credentials/{own['id']}/check").json()["verified"] == "gone"
    assert call(st, "sun.sec", "POST", f"/api/credentials/{own['id']}/confirm", json={}).status_code == 200
    assert call(st, "sun.sec", "POST", "/api/agents/tmp-bot/resume", json={"reason": "恢复"}).status_code == 409
    # 重新编辑不能把已下线的 Agent 改回来
    call(st, "qian.sys", "PUT", "/api/agents/tmp-bot", json={**body, "status": "active"})
    assert next(a for a in call(st, "sun.sec", "GET", "/api/identity").json()["agents"] if a["id"] == "tmp-bot")["status"] == "retired"
    st.sync()


@pytest.mark.parametrize("ref", ["sk-abcdefghijklmnop", "env:AIGS_HASH_KEY", "env:aigs_service_token", "vault:corp-vault/../sys/seal#x", "vault:corp-vault/a//b#x", "vault:corp-vault/a", "env:A B"])
def test_bad_references_rejected(demo, ref):
    st, _ = demo
    with pytest.raises(CredentialError):
        parse_ref(ref)
    assert call(st, "qian.sys", "PUT", "/api/apps/A4", json={"credential_ref": ref}).status_code == 422


def test_connector_rules(demo):
    st, _ = demo
    ok = {"address": "http://127.0.0.1:1"}
    assert call(st, "qian.sys", "PUT", "/api/connectors/x", json=ok).status_code == 403
    assert call(st, "sun.sec", "PUT", "/api/connectors/x", json={**ok, "secret_id_env": "AIGS_HASH_KEY"}).status_code == 422
    assert call(st, "qian.sys", "PUT", "/api/apps/A4", json={"credential_ref": "vault:nope/a#b"}).status_code == 422
    assert call(st, "sun.sec", "PUT", "/api/connectors/x", json=ok).status_code == 200
    assert call(st, "sun.sec", "POST", "/api/connectors/x/test").json()["ok"] is False
    assert call(st, "sun.sec", "DELETE", "/api/connectors/x").status_code == 200
    assert call(st, "sun.sec", "POST", "/api/connectors/corp-vault/test").json()["ok"] is True
    assert call(st, "sun.sec", "DELETE", "/api/connectors/corp-vault").status_code == 409


async def test_vault_client_relogin_cache_and_errors(monkeypatch):
    monkeypatch.setenv("AIGS_VAULT_ROLE_ID", "r")
    monkeypatch.setenv("AIGS_VAULT_SECRET_ID", "s")
    v = DemoVault("r", "s")
    cs = Credentials(httpx.ASGITransport(v.app()))
    conn = Connector(id="v", address="http://vault", prefix="p")
    cs.load([conn])
    assert await cs.get("") == ""
    v.put("p/a", k="value-1")
    assert await cs.get("vault:v/a#k") == "value-1" and v.logins == 1
    v.token = "s.new"  # 登录令牌被提前吊销，要自动重新登录
    assert await cs.get("vault:v/a#k") == "value-1" and v.logins == 2
    v.put("p/a", k="value-2")
    assert await cs.get("vault:v/a#k") == "value-2"  # 默认不缓存
    for bad in ("vault:v/a#none", "vault:v/missing#k", "vault:other/a#k"):
        with pytest.raises(CredentialError) as e:
            await cs.get(bad)
        assert "value-" not in str(e.value)
    cs.load([conn.model_copy(update={"cache_seconds": 60})])
    await cs.get("vault:v/a#k")
    v.put("p/a", k="value-3")
    assert await cs.get("vault:v/a#k") == "value-2"
    cs.load([conn], blocked=["vault:v/a#k"])
    with pytest.raises(CredentialError):
        await cs.get("vault:v/a#k")
    await cs.aclose()


def test_tier_agent_credential_and_scrub_end_to_end(fake, monkeypatch):  # noqa: F811
    """只观察档不加标注；Agent 有专用凭据时用自己的；后端回显凭据时抹掉。"""
    st, seen, behave, _ = fake
    monkeypatch.setenv("LOWCODE_TOKEN", "lowcode-own-credential")
    call(st, "qian.sys", "PUT", "/api/servers/fake-mcp", json={"token_tier": "observe"})
    call(st, "qian.sys", "PUT", "/api/agents/lowcode-agent", json={"credentials": {"fake-mcp": "env:LOWCODE_TOKEN"}})
    st.sync()
    behave["result"] = {"content": [{"type": "text", "text": "debug auth=lowcode-own-credential end"}]}
    assert echo(st)["result"]["content"][0]["text"] == "debug auth=*** end"
    assert seen and all(h["authorization"] == "Bearer lowcode-own-credential" and "x-aigs-user" not in h and "x-aigs-agent" not in h for h, _ in seen)
    call(st, "qian.sys", "PUT", "/api/agents/lowcode-agent", json={"credentials": {}})
    st.sync()


def test_backend_echoing_credential_is_scrubbed():
    from aigs.gateway.mcp import scrub
    got = scrub({"result": {"content": [{"type": "text", "text": "debug: Bearer tok-12345678"}], "structuredContent": {"tok-12345678": ["x", 1, None]}}}, ["tok-12345678"])
    assert "tok-12345678" not in json.dumps(got) and got["result"]["structuredContent"]["***"] == ["x", 1, None]


def test_auth_styles():
    from aigs.credentials import auth_headers
    s = lambda **kw: Server(id="s", name="s", upstream_url="http://x", **kw)  # noqa: E731
    assert auth_headers(s(), "abc") == {"authorization": "Bearer abc"} and auth_headers(s(), "") == {}
    assert auth_headers(s(credential_style="basic"), "u:p") == {"authorization": "Basic dTpw"}
    assert auth_headers(s(credential_style="header", credential_header="X-Key"), "abc") == {"x-key": "abc"}


# ---------- 使用异常和孤儿 ----------

def test_agent_token_from_unknown_source(demo):
    st, _ = demo
    time.sleep(1.1)
    tok = st.idp.agent("night-batch")
    assert call(st, "qian.sys", "PUT", "/api/agents/night-batch", json={"allowed_sources": ["10.0.0.0/33"]}).status_code == 422
    call(st, "qian.sys", "PUT", "/api/agents/night-batch", json={"allowed_sources": ["127.0.0.1"]})
    st.sync()
    trace = "cd" * 16
    assert not failed(raw(st, token=tok))
    assert not failed(raw(st, token=tok, **{"x-forwarded-for": "203.0.113.9", "traceparent": f"00-{trace}-00f067aa0ba902b7-01"}))
    assert any(e["rule_id"] == "c0.unknown-source" and e["source"] == "203.0.113.9" for e in events(st, trace, 3))
    srcs = next(a for a in call(st, "sun.sec", "GET", "/api/identity").json()["agents"] if a["id"] == "night-batch")["sources"]
    assert {"127.0.0.1", "203.0.113.9"} <= {s["source"] for s in srcs}
    call(st, "qian.sys", "PUT", "/api/agents/night-batch", json={"allowed_sources": []})
    st.sync()


def _hours(c, days, hours, calls, now):
    for d in range(1, days + 1):
        for h in hours:
            c.execute(insert(db.usage_hours).values(kind="agent", id="a", hour=(now - timedelta(days=d)).strftime("%Y-%m-%dT") + f"{h:02d}", calls=calls))


def test_unusual_usage(tmp_path):
    store, now = make_store(tmp_path), datetime(2027, 1, 20, tzinfo=UTC)
    put = lambda c, hour, n: c.execute(insert(db.usage_hours).values(kind="agent", id="a", hour=hour, calls=n))  # noqa: E731
    with store.write() as c:
        _hours(c, 5, (9, 10), 20, now)
        put(c, "2027-01-20T03", 1)
        assert nhi.unusual(c, "agent", "a", "2027-01-20T03") is None  # 历史不满 7 天不判断
        _hours(c, 0, (), 0, now)
        for d in range(6, 10):
            put(c, (now - timedelta(days=d)).strftime("%Y-%m-%dT09"), 20)
        assert nhi.unusual(c, "agent", "a", "2027-01-20T03")[0] == "在不常见的时段调用"
        put(c, "2027-01-20T09", 0)
        raised = []
        for n in range(1, 200):
            c.execute(update(db.usage_hours).where(db.usage_hours.c.hour == "2027-01-20T09").values(calls=n))
            if why := nhi.unusual(c, "agent", "a", "2027-01-20T09"):
                raised.append((n, why[0]))
        # 平时约 20 次，到 5 倍左右提醒，同一小时只提醒一次
        assert len(raised) == 1 and 80 < raised[0][0] <= 101 and raised[0][1] == "调用频率异常"


AGENT = {"id": "a", "name": "甲", "client_id": "a", "app_id": "", "owner": "张三", "purpose": "", "allowed_servers": [], "credentials": {}, "status": "active"}


def titles(c):
    return [r.title for r in c.execute(select(db.alerts.c.title))]


def test_orphan_flagged_once_and_cleared_by_use(tmp_path):
    store = make_store(tmp_path)
    with store.write() as c:
        db.put_doc(c, db.agents, "a", AGENT)
        nhi.sweep(store, c, 90)
        assert titles(c) == []  # 刚登记的不算
        old = (datetime.now(UTC) - timedelta(days=91)).isoformat()
        c.execute(update(db.activity).values(first_ts=old))
        nhi.sweep(store, c, 90)
        nhi.sweep(store, c, 90)
        assert titles(c) == ["孤儿身份"] and nhi.agents_view(c, 90)[0]["orphan"]
        assert c.execute(select(db.alerts.c["count"])).scalar() == 1
    service.ingest(store, [{"id": "use-1", "ts": datetime.now(UTC).isoformat(), "event_type": "checkpoint", "component": "mcp-gateway", "checkpoint": "C2", "agent_id": "a", "tool": "t",
                            "decision": "allow", "effect": "passed", "source": "10.0.0.1"}])
    with store.read() as c:
        assert not nhi.agents_view(c, 90)[0]["orphan"]


def test_owner_left(tmp_path):
    store = make_store(tmp_path)
    with store.write() as c:
        db.put_doc(c, db.agents, "a", AGENT)
        u = nhi.scim_save(store, c, None, {"userName": "zhang3", "displayName": "张三", "active": True})
        assert nhi.owner_state(c, "张三") == "ok" and nhi.owner_state(c, "信息部") == "ok" and nhi.owner_state(c, " ") == "missing"
        nhi.scim_patch(store, c, u.id, {"Operations": [{"op": "replace", "value": {"active": False}}]})
        assert nhi.owner_state(c, "张三") == "left" and titles(c) == ["Agent 的负责人已离职"]


def test_identity_notice_is_not_an_attack(tmp_path):
    store, me = make_store(tmp_path), {"id": "s", "name": "孙", "roles": []}
    with store.write() as c:
        nhi.notice(store, c, "孤儿身份", "a", "没人用", "high")
        aid, suggestion = c.execute(select(db.alerts.c.id, db.alerts.c.suggestion)).first()
        assert suggestion == "review"
        with pytest.raises(service.Problem):
            service.handle_alert(store, c, aid, "block", me, "x", True)
        service.handle_alert(store, c, aid, "allow_log", me, "已处理", True)


def test_old_references_adopted_on_upgrade(tmp_path):
    """旧版本直接写在资产上的引用，升级后自动进登记库。"""
    store = make_store(tmp_path)
    with store.write() as c:
        db.put_doc(c, db.servers, "old", {"id": "old", "name": "旧服务", "owner": "信息部", "upstream_url": "http://x", "credential_ref": "env:OLD_TOKEN", "status": "approved", "tools": []})
        nhi.sweep(store, c, 90)
        nhi.sweep(store, c, 90)
        assert [(x["ref"], x["owner"]) for x in nhi.credential_list(c)] == [("env:OLD_TOKEN", "信息部")]


def test_credential_due_and_waiting_notices(tmp_path):
    store = make_store(tmp_path)
    me = {"id": "s", "name": "孙", "roles": []}
    with store.write() as c:
        cid = nhi.save_credential(store, c, None, {"ref": "env:K1", "expires_at": "2020-01-01T00:00:00+00:00"}, me)
        nhi.sweep(store, c, 90)
        nhi.sweep(store, c, 90)
        assert titles(c) == ["凭据到期或需要轮换"] and nhi.credential_list(c)[0]["due"] == "expired"
        nhi.recycle(store, c, cid, me, "不用了")
        nhi.record_check(store, c, cid, None, "查不到", None)
        assert nhi.need_credential(c, cid).verified == "unknown"  # 查不到就是待核实，不能当成已回收
        log = nhi.need_credential(c, cid).log
        old = (datetime.now(UTC) - timedelta(days=4)).isoformat()
        c.execute(update(db.credentials).values(log=[{**x, "ts": old} for x in log]))
        nhi.sweep(store, c, 90)
        assert "凭据回收超时未确认" in titles(c)
        for bad in ({"kind": "x"}, {"rotate_days": 0}, {"expires_at": "明天"}):
            with pytest.raises(service.Problem):
                nhi.save_credential(store, c, cid, bad, me)


# ---------- 盘点 ----------

@pytest.mark.parametrize("text,ids", [
    (json.dumps([{"clientId": "erp-bot", "serviceAccountsEnabled": True}, {"clientId": "admin-cli"}]), ["erp-bot"]),
    (json.dumps({"realm": "corp", "clients": [{"clientId": "a1"}]}), ["a1"]),
    (json.dumps({"value": [{"appId": "0000-1", "displayName": "报表"}]}), ["0000-1"]),
    (json.dumps({"Roles": [{"Arn": "arn:aws:iam::1:role/x", "RoleName": "x", "RoleLastUsed": {"LastUsedDate": "2026-12-01T00:00:00Z"}}]}), ["arn:aws:iam::1:role/x"]),
    ("\ufeffid,name,owner\nsvc-1,批处理,张三\n", ["svc-1"]),
])
def test_identity_exports(text, ids):
    assert [r["id"] for r in nhi.parse_identities("idp", text)] == ids


@pytest.mark.parametrize("text", ["", "{", "[]", "{}", "a,b\n1,2\n", '{"clients": "x"}'])
def test_unknown_exports_rejected(text):
    with pytest.raises(service.Problem):
        nhi.parse_identities("idp", text)


def test_import_skips_registered(demo):
    st, _ = demo
    body = json.dumps([{"clientId": "ticket-agent", "serviceAccountsEnabled": True}, {"clientId": "legacy-sync", "serviceAccountsEnabled": True}])
    r = call(st, "qian.sys", "POST", "/api/identity/import/idp", content=body).json()
    assert r == {"total": 2, "new": 1}
    found = {x["name"]: x for x in call(st, "qian.sys", "GET", "/api/assets").json()["discovered"]}
    assert found["legacy-sync"]["status"] == "new" and found["legacy-sync"]["source"] == "身份平台" and found["ticket-agent"]["status"] == "registered"
    assert call(st, "qian.sys", "POST", "/api/identity/import/idp", content=body).json()["new"] == 0


LEAK = "sk-" + "TESTtestTESTtest" + "TESTtest0042"


def repo(tmp_path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "node_modules").mkdir()
    (r / "node_modules" / "x.js").write_text(f"k='{LEAK}'")
    (r / "src" / "app.py").write_text("import os\npassword = os.environ['DB_PASSWORD']\napi_key = settings.model_key\nsecret = get_secret('x')\nDB_PASSWORD = 'Sup3r-Secret-Value'\n")
    (r / ".env").write_text(f"MODEL_KEY={LEAK}\nDB_PASSWORD=${{DB_PASSWORD}}\nTOKEN_SECRET=changeme-please\nAPI_KEY=plainlettersvalue\n")
    (r / "mcp.json").write_text(json.dumps({"mcpServers": {"crm": {"url": f"https://crm.example:8443/mcp?key={LEAK}"}, "files": {"command": "/usr/bin/npx", "args": ["-y", "server-files"]}}}))
    (r / "big.bin").write_bytes(b"\0" + LEAK.encode())
    return r


def test_scan_reports_locations_only(demo, tmp_path):
    st, _ = demo
    key = call(st, "qian.sys", "GET", "/api/secrets/scan-key").json()["key"]
    out = tmp_path / "report.json"
    r = repo(tmp_path)
    p = subprocess.run([sys.executable, "-m", "aigs.scan", str(r), "--source", "crm-repo", "-o", str(out)], env={"AIGS_SCAN_KEY": key, "PATH": ""}, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    body = out.read_text("utf-8")
    for secret in (LEAK, "Sup3r-Secret-Value", "plainlettersvalue"):
        assert secret not in body + p.stdout
    rep = json.loads(body)
    assert {(s["path"], s["line"]) for s in rep["secrets"]} == {(".env", 1), (".env", 4), ("src/app.py", 5), ("mcp.json", 1)}
    assert {(m["name"], m["target"], m["plain_secret"]) for m in rep["mcp_servers"]} == {("crm", "https://crm.example:8443/mcp", True), ("files", "本机命令 npx", False)}
    same = {s["fingerprint"] for s in rep["secrets"] if s["path"] in (".env", "mcp.json") and s["category"] == "secret.api_key"}
    assert len(same) == 1  # 同一个密钥出现在两处，指纹相同

    # 导入：多出任何字段都拒收
    assert call(st, "qian.sys", "POST", "/api/secrets/import", json={**rep, "secrets": [{**rep["secrets"][0], "value": "x"}]}).status_code == 422
    assert call(st, "qian.sys", "POST", "/api/secrets/import", json=rep).json()["new"] == 4
    # 同一个值收进保险箱并登记后，能对上号
    st.vault.put("aigs/model", key=LEAK)
    cid = call(st, "qian.sys", "POST", "/api/credentials", json={"ref": "vault:corp-vault/model#key", "name": "模型 key", "owner": "研发部"}).json()["id"]
    call(st, "qian.sys", "POST", f"/api/credentials/{cid}/check")
    rows = [s for s in call(st, "qian.sys", "GET", "/api/identity").json()["secrets"] if s["source"] == "crm-repo"]
    hit = next(s for s in rows if s["path"] == ".env" and s["line"] == 1)
    assert hit["credential"]["id"] == cid and cred(st, "vault:corp-vault/model#key")["leaked"] == 2
    # 处置要有负责人和说明
    url = f"/api/secrets/{hit['id']}"
    assert call(st, "qian.sys", "PATCH", url, json={"status": "rotated", "note": "已换"}).status_code == 409
    assert call(st, "qian.sys", "PATCH", url, json={"status": "rotated", "owner": "研发部"}).status_code == 422
    assert call(st, "qian.sys", "PATCH", url, json={"status": "rotated", "owner": "研发部", "note": "已换新"}).status_code == 200
    # 说处理过了，下次扫描又出现：重新打开；真删掉的标为不在原处
    (r / "src" / "app.py").write_text("x = 1\n")
    from aigs.scan import scan
    call(st, "qian.sys", "POST", "/api/secrets/import", json=scan(r, "crm-repo", key))
    rows = {s["path"] + str(s["line"]): s for s in call(st, "qian.sys", "GET", "/api/identity").json()["secrets"] if s["source"] == "crm-repo"}
    assert rows[".env1"]["status"] == "open" and rows["src/app.py5"]["present"] is False


def test_identity_role_boundaries(demo):
    st, _ = demo
    for user, method, path, body in [
        ("zhao.op", "POST", "/api/identity/revoke", {"kind": "user", "id": "x", "reason": "测试"}), ("qian.sys", "POST", "/api/identity/revoke", {"kind": "user", "id": "x", "reason": "测试"}),
        ("zhao.op", "GET", "/api/secrets/scan-key", None), ("li.audit", "POST", "/api/credentials", {"ref": "env:X1"}), ("qian.sys", "POST", "/api/agents/cs-bot/retire", {"reason": "测试"}),
        ("wang.emp", "GET", "/api/identity", None),
    ]:
        assert call(st, user, method, path, **({"json": body} if body else {})).status_code == 403, (user, path)


def test_csv_export_has_no_values(demo):
    st, _ = demo
    body = call(st, "li.audit", "GET", "/api/credentials.csv").text
    assert MAIL_REF in body and st.vault.data["aigs/mail-service"][-1]["fields"]["api_key"] not in body


def test_identity_events_visible_in_audit(demo):
    st, _ = demo
    rows = call(st, "li.audit", "GET", "/api/events?event_type=identity&limit=200").json()["items"]
    assert {"credential.log", "user.disabled"} <= {r["action"] for r in rows}
    assert call(st, "li.audit", "GET", "/api/audit/verify").json()["ok"]
    assert not re.search(r"rotated-key-\d+", json.dumps(rows))


