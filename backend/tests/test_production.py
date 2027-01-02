"""生产化：租户隔离、权限变更二次确认、多实例、数据库迁移、归档和监控。"""
import asyncio
import gzip
import json
import sqlite3
import threading
import time
import uuid
from dataclasses import replace

import httpx
import pytest
from sqlalchemy import func, inspect, select, update

from aigs.common import now_iso
from aigs.control import archive, db, migrate, nhi, service, tenants
from aigs.credentials import CredentialError, Credentials
from aigs.demo.clients import chat
from aigs.settings import Settings, tenant_key
from tests.pg import PG, new_db, table
from tests.test_access import AUD, AUD2, BOSS, OP, SEC, SYS, WHY, assign, confirmed, drop, perms
from tests.test_control import call
from tests.test_gateways import raw

LIN, TANG, MA, KE, FAN = "lin.super", "tang.audit", "ma.sec", "ke.sys", "fan.emp"


def east(st, user, method, path, **kw):
    return call(st, user, method, "/t/east" + path, **kw)


# ---------- 租户 ----------

def test_people_stay_in_their_tenant(demo):
    st, _ = demo
    assert east(st, MA, "GET", "/api/me").json()["roles"] == ["secadmin"] and "superadmin" in east(st, LIN, "GET", "/api/me").json()["roles"]
    # 子公司的人进不了集团，集团的管理员也进不了子公司，哪怕令牌里的角色名一样
    for who in (MA, LIN, FAN):
        assert call(st, who, "GET", "/api/me").status_code == 403, who
    for who in (SEC, SYS, BOSS, AUD, "wang.emp"):
        assert east(st, who, "GET", "/api/me").status_code == 403, who
    assert call(st, MA, "GET", "/api/confirmations/mine").status_code == 403
    assert east(st, TANG, "GET", "/api/tenants/mine").json() == {"now": "east", "items": [{"id": "east", "name": "华东制造子公司"}]}


def test_tenants_share_nothing(demo):
    st, keys = demo
    assert east(st, KE, "GET", "/api/assets").json()["apps"] == [] and call(st, SYS, "GET", "/api/assets").json()["apps"]
    assert east(st, KE, "PUT", "/api/apps/E1", json={"name": "产线助手", "upstream_base_url": st.url("llm") + "/v1", "owner": "柯敏"}).status_code == 200
    key = east(st, KE, "POST", "/api/apps/E1/key").json()["key"]
    gw = lambda k, prefix="": httpx.post(f"{st.url('ai')}{prefix}/v1/chat/completions", json={"model": "m", "messages": [{"role": "user", "content": "你好"}]}, headers={"authorization": f"Bearer {k}"}, timeout=20)  # noqa: E731
    deadline = time.time() + 15
    while gw(key, "/t/east").status_code != 200:
        assert time.time() < deadline
        time.sleep(0.2)
    # 应用 key 只在自己的租户里有效
    assert gw(key).status_code == 401 and gw(keys["A1"], "/t/east").status_code == 401
    # 审计各记各的，链也各是各的
    while not (rows := east(st, TANG, "GET", "/api/events?app_id=E1").json()["items"]):
        assert time.time() < deadline
        time.sleep(0.2)
    assert rows[0]["tenant"] == "east" and call(st, AUD, "GET", "/api/events?app_id=E1").json()["total"] == 0
    assert east(st, TANG, "GET", "/api/audit/verify").json()["ok"] and call(st, AUD, "GET", "/api/audit/verify").json()["ok"]
    # 子公司停掉一条规则，集团不受影响
    assert east(st, MA, "POST", "/api/rules/c1.injection/observe", json=WHY).status_code in (200, 409)
    assert next(r for r in call(st, SEC, "GET", "/api/rules").json() if r["id"] == "c1.injection")["overrides"]


def test_tokens_from_another_tenant_are_rejected_at_the_gateway(demo):
    """子公司的“工单员”和集团的角色名一样，也用不了集团的授权。"""
    st, _ = demo
    r = raw(st, token=st.idp.user(FAN, "ticket-agent"))
    assert r.status_code == 401 and "不属于这个租户" in r.json()["error"]["message"]
    assert raw(st, token=st.idp.user("wang.emp", "ticket-agent")).status_code == 200
    r = httpx.post(f"{st.url('mcp')}/t/east/mcp/db-mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={"authorization": f"Bearer {st.idp.user('wang.emp', 'ticket-agent')}"})
    assert r.status_code == 401


def test_unknown_and_disguised_tenant_paths(demo):
    st, _ = demo
    for path in ("/t/nope/api/me", "/t/main/api/me", "/t/..%2f/api/me", "/t/EAST/api/me"):
        assert httpx.get(st.url("control") + path).status_code == 404, path
    assert httpx.get(st.url("control") + "/t/east/internal/bundle").status_code == 401
    assert httpx.get(st.url("control") + "/t/east/internal/tenants", headers={"x-aigs-service": st.settings.service_token}).status_code == 404
    assert httpx.get(st.url("control") + "/t/east", follow_redirects=False).headers["location"] == "/t/east/"


def test_a_tenant_cannot_reach_other_secrets(monkeypatch):
    monkeypatch.setenv("MAIL_KEY", "集团的")
    monkeypatch.setenv("T_EAST__KEY", "华东的")
    monkeypatch.setenv("T_EAST_WEST__KEY", "另一家的")
    get = lambda t, ref: asyncio.run(Credentials(tenant=t).get(ref))  # noqa: E731
    assert get("main", "env:MAIL_KEY") == "集团的" and get("east", "env:T_EAST__KEY") == "华东的" and get("east-west", "env:T_EAST_WEST__KEY") == "另一家的"
    for t, ref in (("east", "env:MAIL_KEY"), ("main", "env:T_EAST__KEY"), ("east-2", "env:T_EAST__KEY"), ("east", "env:T_EAST_WEST__KEY"), ("east-west", "env:T_EAST__KEY")):
        with pytest.raises(CredentialError):
            get(t, ref)


def test_tenant_secrets_are_checked_when_saved(demo):
    st, _ = demo
    assert east(st, KE, "PUT", "/api/servers/x", json={"name": "x", "upstream_url": "http://127.0.0.1:1/mcp", "credential_ref": "env:MAIL_KEY"}).status_code == 422
    # 连接器也不能借用集团登录凭据产品的身份
    r = east(st, MA, "PUT", "/api/connectors/v", json={"name": "v", "address": "https://vault.example"})
    assert r.status_code == 422 and "AIGS_VAULT_EAST__" in r.json()["detail"]


def test_tenant_settings_do_not_inherit_secrets(monkeypatch):
    monkeypatch.setenv("AIGS_SCIM_TOKEN_EAST", "only-east")
    main = replace(Settings(), scim_token="main-token", original_key_ref="env:X", data_dir="/d", control_url="http://c", console_url="https://aigs.example")
    t = main.for_tenant("east")
    assert (t.scim_token, t.original_key_ref, t.control_url, t.console_url, t.data_dir) == ("only-east", "", "http://c/t/east", "https://aigs.example/t/east", "/d/tenants/east")
    assert t.hash_key != main.hash_key and t.sts_issuer.endswith("/t/east") and main.for_tenant("west").scim_token == ""


def test_group_sees_numbers_only(demo):
    st, _ = demo
    raw(st, token=st.idp.user("wang.emp", "ticket-agent"))
    time.sleep(1)
    rows = {t["id"]: t for t in call(st, AUD, "GET", "/api/group").json()["tenants"]}
    assert set(rows) == {"main", "east"} and rows["main"]["calls"] > 0 and rows["east"]["ready"]
    assert not {"items", "events", "rules", "credential_ref"} & set(rows["east"])
    assert call(st, OP, "GET", "/api/group").status_code == 403
    # 子公司没有这一页，也不能建租户
    assert east(st, TANG, "GET", "/api/group").status_code == 403 and "group" not in perms_of(st, LIN)


def perms_of(st, who):
    return east(st, who, "GET", "/api/me").json()["perms"]


def test_creating_a_tenant_needs_two_people(demo):
    st, _ = demo
    new = lambda who=BOSS, **kw: call(st, who, "POST", "/api/group/tenants", json={"id": "west", "name": "西部", "superadmin": "a.super", "auditor": "b.audit", **WHY, **kw})  # noqa: E731
    assert new(SYS).status_code == 403 and new(id="main").status_code == 422 and new(id="Bad_Id").status_code == 422
    assert new(auditor="a.super").status_code == 422 and new(superadmin="").status_code == 422 and new(issuers=["https://x"]).status_code == 422
    rid = new().json()["id"]
    assert call(st, BOSS, "POST", f"/api/access/requests/{rid}/decision", json={"approve": True}).status_code == 403
    assert httpx.get(st.url("control") + "/t/west/healthz").status_code == 404
    assert call(st, AUD, "POST", f"/api/access/requests/{rid}/decision", json={"approve": True}).status_code == 200
    assert httpx.get(st.url("control") + "/t/west/healthz").status_code == 200
    with st.services["control"].app.apps["west"].state.store.read() as c:
        assert {(r.user_id, r.role) for r in c.execute(select(db.role_assignments))} == {("a.super", "superadmin"), ("b.audit", "auditor")}


def test_suspended_tenant_is_refused_by_gateways(demo):
    st, _ = demo
    ping = lambda: httpx.get(st.url("ai") + "/t/east/healthz").status_code  # noqa: E731
    assert call(st, AUD, "POST", "/api/group/tenants/east/suspend", json=WHY).status_code == 403
    for action, want in (("suspend", 403), ("resume", 200)):
        assert call(st, BOSS, "POST", f"/api/group/tenants/east/{action}", json=WHY).status_code == 200
        deadline = time.time() + 15
        while ping() != want:
            assert time.time() < deadline
            time.sleep(0.2)
    assert east(st, TANG, "GET", "/api/me").status_code == 200


# ---------- 给人加权限要两个人 ----------

def test_permission_changes_need_a_second_person(demo):
    st, _ = demo
    ask = lambda: call(st, BOSS, "POST", "/api/access/assignments", json={"user_id": "chen.emp", "role": "operator", **WHY})  # noqa: E731
    decide = lambda rid, who, ok=True: call(st, who, "POST", f"/api/access/requests/{rid}/decision", json={"approve": ok})  # noqa: E731
    rid = ask().json()["id"]
    assert call(st, "chen.emp", "GET", "/api/alerts").status_code == 403  # 还没生效
    assert decide(rid, BOSS).status_code == 403 and decide(rid, SEC).status_code == 403
    assert decide(rid, AUD, False).status_code == 200 and decide(rid, AUD).status_code == 409
    row = next(r for r in call(st, AUD, "GET", "/api/access/requests").json() if r["id"] == rid)
    assert row["status"] == "rejected" and "操作员" in row["summary"] and "payload" not in row
    # 发起人自己可以撤回，但不能确认
    assert decide(ask().json()["id"], BOSS, False).status_code == 200
    # 过期作废
    rid = ask().json()["id"]
    store = st.services["control"].app.state.store
    with store.write() as c:
        c.execute(update(db.access_requests).where(db.access_requests.c.id == rid).values(created_at="2020-01-01"))
    st.services["control"].app.state.sweep()
    assert decide(rid, AUD).status_code == 409
    # 调整权限分派也一样；没有变化的不用提
    r = call(st, BOSS, "PUT", "/api/access/perms/alerts", json={"edit": {"roles": ["secadmin"]}, **WHY})
    assert r.json()["pending"] and perms(st, OP)["alerts"] == "edit" and decide(r.json()["id"], AUD, False).status_code == 200
    assert call(st, BOSS, "PUT", "/api/access/perms/alerts", json={"edit": {"roles": ["operator", "secadmin"]}, **WHY}).status_code == 409


def test_nobody_confirms_his_own_role(demo):
    st, _ = demo
    aid = assign(st, "chen.emp", "superadmin").json()["id"]
    try:
        rid = call(st, BOSS, "POST", "/api/access/assignments", json={"user_id": "new.one", "role": "auditor", **WHY}).json()["id"]
        store = st.services["control"].app.state.store
        with store.write() as c:
            c.execute(update(db.access_requests).where(db.access_requests.c.id == rid).values(target="chen.emp"))
        assert call(st, "chen.emp", "POST", f"/api/access/requests/{rid}/decision", json={"approve": True}).status_code == 403
        assert confirmed(st, httpx.Response(200, json={"id": rid}), AUD2).status_code == 200
    finally:
        drop(st, aid)
        with st.services["control"].app.state.store.write() as c:
            c.execute(db.role_assignments.delete().where(db.role_assignments.c.user_id == "new.one"))


# ---------- 多个控制面实例 ----------

@pytest.fixture
def twins(tmp_path):
    """两个控制面实例连同一个库。"""
    s = replace(Settings(), data_dir=str(tmp_path), db_url=new_db())
    a, b = db.Store(s), db.Store(s)
    service.bootstrap(a)
    return a, b


def event(**kw):
    return {"id": uuid.uuid4().hex, "ts": now_iso(), "event_type": "checkpoint", "component": "mcp-gateway", "checkpoint": "C2", "agent_id": "bot", "user_id": "u1", "user_name": "甲", "app_id": "A", "server": "s", "tool": "t",
            "decision": "allow", "effect": "passed", "mode": "observe", "trace_id": uuid.uuid4().hex, "latency_ms": 1.5, **kw}


def test_two_instances_write_one_chain(twins):
    errors = []

    def work(store):
        try:
            for _ in range(15):
                service.ingest(store, [event() for _ in range(7)])
        except Exception as e:
            errors.append(e)
    ts = [threading.Thread(target=work, args=(s,)) for s in twins for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errors
    with twins[0].read() as c:
        assert twins[0].verify_chain(c) == {"ok": True, "checked": 420, "broken_at": None}
        assert c.execute(select(func.sum(db.event_daily.c.calls))).scalar() == 420 and c.execute(select(db.activity.c.calls)).scalar() == 420


def test_background_work_runs_on_one_instance(twins):
    a, b = twins
    assert a.lease("sweep", 0.6) and not b.lease("sweep", 0.6) and a.lease("sweep", 0.6)
    a.release()
    b._held.clear()
    assert b.lease("sweep", 0.6)
    # 拿着租约的实例挂掉：到期后别的实例接手
    time.sleep(0.7)
    a._held.clear()
    assert a.lease("sweep", 30)


def test_same_batch_counts_once_and_odd_values_are_safe(twins):
    a, _ = twins
    e = event(tool="长" * 900 + "\0", agent_id="bot\0x")
    assert service.ingest(a, [dict(e), dict(e), event()]) == 2 and service.ingest(a, [dict(e)]) == 0
    with a.read() as c:
        row = c.execute(select(db.events).where(db.events.c.id == e["id"])).first()
        assert len(row.tool) == 300 and row.agent_id == "botx" and a.verify_chain(c)["ok"]


def test_batches_still_notice_sudden_use(twins):
    a, _ = twins
    with a.write() as c:
        for d in range(1, 9):
            for h in range(24):
                c.execute(db.usage_hours.insert().values(kind="agent", id="bot", hour=f"2027-01-{d:02d}T{h:02d}", calls=10))
    batch = lambda n: [event(ts="2027-01-20T10:00:00.000+00:00") for _ in range(n)]  # noqa: E731
    titles = lambda: sum("频率异常" in json.dumps(r.payload, ensure_ascii=False) or "频率异常" in r.payload for r in a.read().execute(select(db.events.c.payload).where(db.events.c.event_type == "identity")))  # noqa: E731
    service.ingest(a, batch(50))
    assert titles() == 0
    service.ingest(a, batch(50))
    service.ingest(a, batch(50))
    assert titles() == 1


def test_long_chain_is_verified_in_the_background(twins):
    a, b = twins
    service.ingest(a, [event() for _ in range(30)])
    assert a.verify_in_parts()["ok"]
    with a.write() as c:
        seq = c.execute(select(func.max(db.events.c.seq))).scalar() - 3
        c.execute(update(db.events).where(db.events.c.seq == seq).values(decision="deny"))
    a.release()
    assert b.verify_in_parts()["broken_at"] == seq
    with a.read() as c:
        assert a.last_verify(c)["ok"] is False


# ---------- 数据库迁移和归档 ----------

def test_refuses_to_start_on_an_old_schema(tmp_path, monkeypatch):
    s = replace(Settings(), data_dir=str(tmp_path), db_url=new_db())
    monkeypatch.setenv("AIGS_AUTO_MIGRATE", "false")
    with pytest.raises(migrate.SchemaBehind):
        db.Store(s)
    store = db.Store(s, check=False)
    assert migrate.upgrade(store) == ("", migrate.head()) and migrate.upgrade(store) == (migrate.head(), migrate.head())
    db.Store(s)


def test_old_sqlite_data_is_upgraded_in_place(tmp_path):
    """第六批及以前没有版本记录，也没有每日汇总。"""
    s = replace(Settings(), data_dir=str(tmp_path), db_url="")
    a = db.Store(s)
    service.bootstrap(a)
    service.ingest(a, [event(), event(checkpoint="C3"), event(user_id="", agent_id="solo")])
    a.engine.dispose()
    with sqlite3.connect(tmp_path / "control.db") as c:
        for t in ("schema_version", "event_daily", "user_daily", "leases", "tenants", "access_requests", "sessions", "signing_keys", "app_changes", "chain_marks", "appeals", "exemptions", "vendor_grants", "taints", "task_state", "score_history", "findings", "redteam_runs", "incidents", "partners", "lang_daily", "analysis_runs"):
            c.execute(f"drop table {t}")
        c.execute("drop index ix_alerts_incident_id")
        c.execute("alter table alerts drop column incident_id")
        for k in ("kind", "title", "payload"):
            c.execute(f"alter table changes drop column {k}")
        for (name,) in c.execute("select name from sqlite_master where name like 'ix_events_%_seq' or name like 'ix_events_%_rare'").fetchall():
            c.execute(f"drop index {name}")
        c.execute("create index ix_events_filter on events(app_id, agent_id, ts)")
        c.execute("create index ix_events_event_type on events(event_type)")
    b = db.Store(s)
    with b.read() as c:
        assert b.verify_chain(c)["ok"] and migrate.current(c) == migrate.head()
        assert c.execute(select(func.sum(db.event_daily.c.calls))).scalar() == 3
        assert [(r.user_id, r.agent_id, r.calls) for r in c.execute(select(db.user_daily))] == [("u1", "bot", 1)]


@pytest.mark.skipif(not PG, reason="要有 PostgreSQL")
def test_move_from_sqlite_to_postgresql(tmp_path):
    a = db.Store(replace(Settings(), data_dir=str(tmp_path), db_url=""))
    service.bootstrap(a)
    service.ingest(a, [event() for _ in range(1200)])
    b = db.Store(replace(Settings(), data_dir=str(tmp_path), db_url=new_db()))
    url = f"sqlite:///{tmp_path}/control.db"
    assert migrate.copy(url, b) > 1200
    with pytest.raises(SystemExit):
        migrate.copy(url, b)  # 有数据了就不再搬
    service.ingest(b, [event()])  # 序号接着往下走
    with b.read() as c:
        assert b.verify_chain(c) == {"ok": True, "checked": 1201 + c.execute(select(func.count()).select_from(db.events).where(db.events.c.event_type != "checkpoint")).scalar(), "broken_at": None}


def test_archive_keeps_the_chain_whole(twins, tmp_path):
    a, _ = twins
    service.ingest(a, [event(ts="2026-01-01T00:00:00.000+00:00") for _ in range(25)] + [event() for _ in range(5)])
    made = archive.run(a, 180, tmp_path / "out", part=10)
    assert [h["count"] for h in made] == [10, 10, 5]
    with a.read() as c:
        assert a.verify_chain(c)["ok"] and c.execute(select(func.count()).select_from(db.events).where(db.events.c.event_type == "checkpoint")).scalar() == 5
    service.ingest(a, [event()])
    path = tmp_path / "out" / made[1]["file"]
    assert archive.check(path, a.hash_key)["count"] == 10 and made[1]["prev_hash"] == made[0]["last_hash"]
    # 改一个字就对不上
    rows = gzip.open(path, "rt", encoding="utf-8").read().replace('\\"allow\\"', '\\"deny\\"', 1)
    path.chmod(0o600)
    with gzip.open(path, "wt", encoding="utf-8") as f:
        f.write(rows)
    with pytest.raises(ValueError):
        archive.check(path, a.hash_key)
    assert archive.run(a, 180, tmp_path / "out") == []


def test_archive_waits_for_siem(tmp_path):
    a = db.Store(replace(Settings(), data_dir=str(tmp_path), db_url=new_db(), siem_url="https://siem.example"))
    service.ingest(a, [event(ts="2026-01-01T00:00:00.000+00:00")])
    assert archive.run(a, 180, tmp_path / "out") == []  # 还没转发
    with a.write() as c:
        a.set_kv(c, "siem_cursor", "1")
    assert len(archive.run(a, 180, tmp_path / "out")) == 1


def test_each_tenant_has_its_own_key(tmp_path):
    s = replace(Settings(), data_dir=str(tmp_path), db_url=new_db())
    a, b = db.Store(s), db.Store(s, "east")
    assert b.hash_key == tenant_key(a.hash_key, "east") != a.hash_key
    service.ingest(b, [event()])
    with a.read() as x, b.read() as y:
        assert x.execute(select(func.count()).select_from(db.events)).scalar() == 0 and y.execute(select(func.count()).select_from(db.events)).scalar() == 1
    assert tenants.ids(a) == [] and table(b, "events") != table(a, "events") or not b.pg


# ---------- 监控 ----------

def test_metrics_need_a_token_and_hold_no_content(demo):
    st, keys = demo
    chat(st, keys["A1"], "我的手机 13912345678")
    get = lambda n, **h: httpx.get(st.url(n) + "/metrics", headers=h)  # noqa: E731
    assert all(get(n).status_code == 404 for n in ("control", "ai", "mcp", "detection"))  # 没配置令牌就不开放
    from aigs.control.app import gauges
    from aigs.metrics import REGISTRY, generate_latest
    gauges(st.services["control"].app.state.store)
    for n in ("ai", "mcp"):
        st.services[n].app.state.gw.rt.gauges()
    text = generate_latest(REGISTRY).decode()
    for name in ("aigs_checkpoint_events_total", "aigs_detection_seconds_bucket", "aigs_open_alerts", "aigs_audit_queue_events", "aigs_policy_age_seconds", "aigs_audit_ingested_total"):
        assert name in text, name
    assert "13912345678" not in text and "王可" not in text and "wang.emp" not in text


def test_metrics_token(monkeypatch):
    from aigs.detection.service import create_app
    monkeypatch.setenv("AIGS_METRICS_TOKEN", "mt")
    app = create_app()

    async def get(**h):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://d") as c:
            return (await c.get("/metrics", headers=h)).status_code
    assert asyncio.run(get()) == 401 and asyncio.run(get(authorization="Bearer mt")) == 200


def test_ready_only_when_it_can_work(demo, tmp_path):
    st, _ = demo
    assert all(httpx.get(st.url(n) + "/readyz").status_code == 200 for n in ("control", "ai", "mcp", "detection"))
    from aigs.gateway.runtime import Runtime
    rt = Runtime("ai-gateway", replace(st.settings, data_dir=str(tmp_path)))
    assert rt.ready()[1] == 503  # 一次策略都没拿到过
    store = st.services["control"].app.state.store
    good, store.ping = store.ping, lambda: 1 / 0
    try:
        assert httpx.get(st.url("control") + "/readyz").status_code == 503 and httpx.get(st.url("control") + "/healthz").status_code == 200
    finally:
        store.ping = good


def test_daily_numbers_match_the_records(demo):
    st, _ = demo
    time.sleep(1)
    with st.services["control"].app.state.store.read() as c:
        e, d = db.events, db.event_daily
        assert c.execute(select(func.sum(d.c.calls))).scalar() == c.execute(select(func.count()).select_from(e).where(e.c.event_type == "checkpoint")).scalar()
        assert all(u["name"] == "王可" for u in nhi.delegations(c) if u["user_id"] == "wang.emp")


async def test_audit_survives_a_killed_gateway(tmp_path):
    """网关被强制结束：还没上报的审计在本地日志里，重启后补传；明文原文不落盘。"""
    import httpx

    from aigs.gateway.runtime import AuditEmitter
    from aigs.settings import Settings
    got, up = [], [False]

    def control(request):
        if not up[0]:
            return httpx.Response(503)
        got.extend(json.loads(request.content))
        return httpx.Response(200)

    def start():
        return AuditEmitter(Settings(data_dir=str(tmp_path)), httpx.AsyncClient(transport=httpx.MockTransport(control), base_url="http://c"), "ai-gateway")

    first = start()
    ids = [first.emit(event_type="checkpoint", checkpoint="C1", app_id="A1", detail=f"第{i}条", _original="身份证原文" if i == 0 else "") for i in range(5)]
    first._out.write('{"id": "写了一半')  # 正在写的时候被结束
    disk = b"".join(p.read_bytes() for p in tmp_path.iterdir())
    assert "身份证原文".encode() not in disk and b"_original" not in disk and json.dumps("身份证原文").strip('"').encode() not in disk

    second = start()  # 没有调用 stop 或 flush，等于 kill -9
    await second.flush()
    assert second.spooled == 5 and not got and not list(tmp_path.glob("*.part"))
    ids.append(second.emit(event_type="checkpoint", checkpoint="C4", app_id="A1"))
    third = start()
    assert third.spooled == 5
    up[0] = True
    await third.flush()
    assert sorted(e["id"] for e in got) == sorted(ids) and "原文没有保存" in next(e for e in got if e["id"] == ids[0])["detail"]
    assert not list(tmp_path.glob("audit-*")) and third.spooled == 0


async def test_long_backlog_resumes_where_it_stopped(tmp_path):
    """积压很多时按块补传，中途再断也从断的地方接着传；磁盘写不进去时不影响业务。"""
    import httpx

    from aigs.gateway.runtime import AuditEmitter
    from aigs.settings import Settings
    sizes, limit = [], [0]

    def control(request):
        if len(sizes) >= limit[0]:
            return httpx.Response(503)
        sizes.append(len(json.loads(request.content)))
        return httpx.Response(200)

    a = AuditEmitter(Settings(data_dir=str(tmp_path)), httpx.AsyncClient(transport=httpx.MockTransport(control), base_url="http://c"), "mcp-gateway")
    for _ in range(1000):
        a.emit(event_type="checkpoint", checkpoint="C2")
    await a.flush()
    assert a.spooled == 1000
    limit[0], a.retry_at = 2, 0.0
    await a.flush()
    assert sizes == [200, 200] and a.spooled == 600
    limit[0], a.retry_at = 99, 0.0
    await a.flush()
    assert sizes == [200] * 5 and not a.spool.exists() and a.spooled == 0

    a.journal = a.spool = tmp_path / "没有这个目录" / "x.jsonl"
    limit[0] = 0
    a.emit(event_type="checkpoint", checkpoint="C2")
    await a.flush()
    await a.flush(final=True)
    assert len(a.queue) == 1


def test_alert_rules_use_real_metrics():
    """告警规则里写错指标名不会报错，只会永远不响。"""
    import re
    from pathlib import Path

    from aigs.metrics import REGISTRY
    text = (Path(__file__).parents[2] / "deploy" / "prometheus-rules.yml").read_text("utf-8")
    known = {n + s for m in REGISTRY.collect() for n in (m.name,) for s in ("", "_total", "_bucket", "_count", "_sum")}
    used = set(re.findall(r"\baigs_[a-z_]+", text))
    assert used and not used - known


def test_migrations_match_the_models(tmp_path):
    """改了表结构却忘了加迁移：新装和升级出来的库会不一样。"""
    from alembic.autogenerate import compare_metadata
    from alembic.runtime.migration import MigrationContext
    store = db.Store(Settings(data_dir=str(tmp_path), service_token="s" * 32, hash_key="h" * 32, db_url=new_db() if PG else ""))
    with store.engine.connect() as c:
        here = {t.name for t in db.md.sorted_tables}
        assert here <= set(inspect(c).get_table_names(schema=store.schema))
        for t in db.md.sorted_tables:
            insp = inspect(c)
            assert {x["name"] for x in insp.get_columns(t.name, schema=store.schema)} == {x.name for x in t.columns}, t.name
            # 唯一约束自带的索引名由数据库生成，只比较我们命名的
            assert {i.name for i in t.indexes} <= {x["name"] for x in insp.get_indexes(t.name, schema=store.schema)}, t.name
        if not store.pg:
            diff = compare_metadata(MigrationContext.configure(c, opts={"version_table": "schema_version"}), db.md)
            assert not [d for d in diff if isinstance(d, tuple) and d[0].startswith(("add_", "remove_table", "remove_column"))]


def test_tenants_never_share_a_sqlite_file(tmp_path):
    """显式写了 SQLite 地址时，每个租户也要有自己的文件。"""
    s = replace(Settings(), data_dir=str(tmp_path), db_url=f"sqlite:///{tmp_path / 'all.db'}")
    a, b = db.Store(s), db.Store(s, "east")
    for x in (a, b):
        service.bootstrap(x)
    service.ingest(a, [event(app_id="集团的")])
    with b.read() as c:
        assert c.execute(select(func.count()).select_from(db.events).where(db.events.c.app_id == "集团的")).scalar() == 0
    assert (tmp_path / "all-east.db").exists()
    with pytest.raises(RuntimeError):
        db.Store(replace(s, db_url="sqlite://"), "east")


def test_background_verification_returns_its_result(demo, monkeypatch):
    """记录多时校验在后台做：页面轮询要能等到结果，不会每问一次就重来一遍。"""
    import time
    st, _ = demo
    monkeypatch.setattr("aigs.control.app.VERIFY_NOW", 0)
    first = call(st, AUD, "GET", "/api/audit/verify").json()
    assert first["running"]
    for _ in range(50):
        out = call(st, AUD, "GET", "/api/audit/verify?start=false").json()
        if not out["running"]:
            break
        time.sleep(0.1)
    assert out["ok"] is True and out["checked"] > 0
    assert call(st, AUD, "GET", "/api/audit/verify?start=false").json() == out


async def test_uploads_are_split_by_size(tmp_path):
    """带加密原文的一批可能很大，按大小切开，控制面才不会因为超限一直拒收。"""
    import httpx

    from aigs.gateway.runtime import BATCH_BYTES, AuditEmitter
    sizes, up = [], [False]

    def control(request):
        if not up[0]:
            return httpx.Response(503)
        sizes.append(len(request.content))
        return httpx.Response(413 if len(request.content) > 16 * 2**20 else 200)

    a = AuditEmitter(Settings(data_dir=str(tmp_path)), httpx.AsyncClient(transport=httpx.MockTransport(control), base_url="http://c"), "ai-gateway")
    for final in (False, True):  # 先走排队文件，再走内存
        up[0] = final
        for _ in range(200):
            a.emit(event_type="checkpoint", checkpoint="C1", original={"data": "x" * 100_000})
        await a.flush(final=final)
    assert a.spooled == 0 and not a.queue and len(sizes) == 10 and max(sizes) <= BATCH_BYTES + 1000


# ---------- 审计表分区和分段校验 ----------

def parts(store):
    with store.read() as c:
        return c.exec_driver_sql(f'select no, lo, hi from "{store.schema}".event_parts order by no').all()


@pytest.mark.skipif(not PG, reason="分区只在 PostgreSQL 上用")
def test_partitions_grow_and_shrink(tmp_path, monkeypatch):
    """写到下一段时自动接上；归档后空段整段删掉；控制面的账号删不掉还有数据的段。"""
    from sqlalchemy import text
    monkeypatch.setattr(db, "PARTITION", 100)
    a = db.Store(replace(Settings(), data_dir=str(tmp_path), db_url=new_db()))
    service.bootstrap(a)
    old = "2026-01-01T00:00:00.000+00:00"
    for _ in range(7):
        service.ingest(a, [event(ts=old) for _ in range(50)])
        a.extend()
    service.ingest(a, [event() for _ in range(30)])
    with a.read() as c:
        last = c.execute(select(func.max(db.events.c.seq))).scalar()
        assert a.verify_chain(c)["ok"] and a.room(c) >= 100
    n = len(parts(a))
    assert n >= 5 and a.extend() == 0
    with a.write() as c:
        assert a.drop_empty(c, last) == 0  # 还有数据，一段都不删
    made = archive.run(a, 180, tmp_path / "out", part=90)
    assert sum(x["count"] for x in made) >= 350 and len(parts(a)) < n
    with a.read() as c:
        assert a.verify_chain(c)["ok"]
        # 同一条重复上报，即使原来那条在更早的段里，也不会重复
        one = json.loads(c.execute(select(db.events.c.payload).order_by(db.events.c.seq.desc())).scalar())
    for _ in range(4):
        service.ingest(a, [event() for _ in range(50)])
        a.extend()
    assert service.ingest(a, [one]) == 0
    with a.read() as c:
        plan = "\n".join(x[0] for x in c.execute(text(f'explain select seq from "{a.schema}".events where seq > {last} order by seq limit 5')))
        assert "events_p1 " not in plan  # 只看用得到的段


def test_marks_make_daily_checks_cheap(twins, monkeypatch):
    """校验过的记下位置，第二天只查新的和一部分旧的；旧记录被改，轮到时查得出来。"""
    monkeypatch.setattr(db, "MARK", 5000)
    a, b = twins
    for _ in range(3):
        service.ingest(a, [event() for _ in range(5000)])
    first = a.verify_in_parts()
    assert first["ok"] and first["checked"] >= 15000
    with a.read() as c:
        marks = a.marks(c)
    assert len(marks) == 3
    service.ingest(a, [event() for _ in range(10)])
    second = a.verify_in_parts()
    assert second["ok"] and second["fresh"] < 5000 and second["again"] == 5000 and second["checked"] == first["checked"] + 10
    # 改最早没重查的一段
    with a.write() as c:
        c.execute(update(db.events).where(db.events.c.seq == marks[1]["start"] + 7).values(user_id="别人"))
    a.release()
    bad = [b.verify_in_parts() for _ in range(3)]
    assert any(x["broken_at"] == marks[1]["start"] + 7 for x in bad)
    # 伪造校验记录没有用：签名不对就从那里开始重查
    with a.write() as c:
        c.execute(update(db.chain_marks).values(checked_at="2099-01-01"))
    with a.read() as c:
        assert a.marks(c) == []
    b.release()
    assert a.verify_in_parts()["broken_at"] == marks[1]["start"] + 7


def test_archiving_in_the_middle_of_a_mark(twins, tmp_path, monkeypatch):
    monkeypatch.setattr(db, "MARK", 5000)
    a, _ = twins
    service.ingest(a, [event(ts="2026-01-01T00:00:00.000+00:00") for _ in range(7000)])
    service.ingest(a, [event() for _ in range(8100)])
    assert a.verify_in_parts()["ok"]
    a.release()
    archive.run(a, 180, tmp_path / "out")
    a.release()
    with a.read() as c:
        marks = a.marks(c)
    assert len(marks) == 2 and marks[0]["n"] < 5000
    out = a.verify_in_parts(again=1)
    assert out["ok"] and out["again"] == sum(m["n"] for m in marks) and out["fresh"] < 5000


def test_full_verification_from_the_command_line(tmp_path, monkeypatch, capsys):
    from aigs.control import verify
    monkeypatch.setattr(db, "MARK", 5000)
    monkeypatch.setenv("AIGS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AIGS_DB_URL", new_db())
    monkeypatch.setenv("AIGS_AUTO_MIGRATE", "true")
    a = db.Store(Settings())
    service.bootstrap(a)
    service.ingest(a, [event() for _ in range(12_000)])
    assert verify.main(["--jobs", "2"]) == 0 and "完整，12" in capsys.readouterr().out
    with a.write() as c:
        seq = c.execute(select(func.min(db.events.c.seq))).scalar() + 3000
        c.execute(update(db.events).where(db.events.c.seq == seq).values(app_id="别的应用"))
    assert verify.main([]) == 1 and f"第 {seq} 条" in capsys.readouterr().out


def test_daily_check_runs_beside_other_background_work(demo):
    """每日校验在单独的线程里做，审计被改动时发出提醒。"""
    import time
    st, _ = demo
    app = st.services["control"].app.apps["main"]
    store = app.state.store
    with store.write() as c:
        store.set_kv(c, "verify", "{}")
        row = c.execute(select(db.events.c.seq, db.events.c.decision).where(db.events.c.event_type == "checkpoint").limit(1)).first()
        seq, real = row
        c.execute(update(db.events).where(db.events.c.seq == seq).values(decision="改过"))
    try:
        asyncio.run_coroutine_threadsafe(app.state.hourly(), app.state.loop).result(20)
        deadline = time.time() + 10
        while time.time() < deadline:
            with store.read() as c:
                if c.execute(select(db.alerts.c.id).where(db.alerts.c.title == "审计记录被改动")).first():
                    return
            time.sleep(0.1)
        raise AssertionError("没有提醒")
    finally:
        with store.write() as c:
            c.execute(update(db.events).where(db.events.c.seq == seq).values(decision=real))
            store.set_kv(c, "verify", "{}")
