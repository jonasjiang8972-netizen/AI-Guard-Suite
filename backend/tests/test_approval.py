"""流程审批走 IM：推送、验签、去重、升级、降级、抄送和通知（FR-51）。"""
import json
import time
import uuid

import httpx
import pytest
from sqlalchemy import select, update

from aigs.control import db, nhi, service
from aigs.policy.models import Rule
from tests.test_control import call

CH = "/api/im-channels/demo-im"
ROUTE = {"channel": "demo-im", "timeout_minutes": 60, "cc": ["sec-team@hengyuan.example"], "levels": [{"title": "主负责人", "user_id": "zhou.appr"}, {"title": "A 岗", "user_id": "wu.appr"}]}


def until(fn, timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if got := fn():
            return got
        time.sleep(0.05)
    raise AssertionError("等不到结果")


def submit(st, reason="测试 IM 审批", author="sun.sec", **rule) -> tuple[str, str]:
    rid = "c1.im-" + uuid.uuid4().hex[:8]
    doc = {"id": rid, "name": f"IM 测试 {rid[-4:]}", "checkpoint": "C1", "kind": "content", "categories": ["pii"], "action": "redact", "mode": "block", "scope": {"apps": ["A5"]}, **rule}
    base = f"/api/rules/{rid}/versions/{call(st, author, 'POST', '/api/rules', json={'rule': doc, 'reason': '新增'}).json()['version']}"
    assert call(st, author, "POST", base + "/sandbox", json={}).json()["status"] == "passed"
    assert call(st, author, "POST", base + "/shadow").status_code == 200
    r = call(st, author, "POST", base + "/submit", json={"reason": reason})
    assert r.status_code == 200, r.text
    return rid, r.json()["change_id"]


def change(st, cid) -> dict:
    return next(x for x in call(st, "sun.sec", "GET", "/api/changes").json() if x["id"] == cid)


def log(st, cid, action="") -> list[dict]:
    rows = call(st, "li.audit", "GET", "/api/events?event_type=approval&limit=200").json()["items"]
    return [x for x in rows if x.get("change_id") == cid and (not action or x["action"] == action)]


def overdue(st, cid):
    """把时限拨到过去，再跑一次定时检查。"""
    store = st.services["control"].app.state.store
    with store.write() as c:
        c.execute(update(db.approvals).where(db.approvals.c.id == cid).values(deadline="2020-01-01T00:00:00+00:00"))
    st.services["control"].app.state.sweep()


def test_approve_in_im_activates_rule(demo):
    st, _ = demo
    n, m = len(st.im.cards), len(st.im.mails)
    rid, cid = submit(st, "客户电话 13812345678 出现在投诉里，需要脱敏")
    card = st.im.wait("im-zhou", n)
    text = json.dumps(card["facts"], ensure_ascii=False)
    assert "孙岚" in text and "新规则，阻断模式" in text and "理由" in text
    assert "13812345678" not in text and card["link"].endswith("/#/rules/changes")  # 发到平台外面的内容要脱敏
    mail = until(lambda: st.im.mails[m:])[0]
    assert mail["to"] == ["sec-team@hengyuan.example"] and "13812345678" not in mail["text"] and "回复邮件不能审批" in mail["text"] and card["token"] not in mail["raw"]
    assert not any(r["id"] == rid and r["active"] for r in call(st, "sun.sec", "GET", "/api/rules").json())

    assert st.im.press(card, "approve").json() == {"ok": True, "message": "已同意"}
    ch = change(st, cid)
    assert (ch["status"], ch["decided_by"]) == ("approved", "zhou.appr") and ch["approval"]["reference"].startswith("IM-")
    assert any(r["id"] == rid and r["active"] for r in call(st, "sun.sec", "GET", "/api/rules").json())
    got = log(st, cid, "result")[0]
    assert got["im_user"] == "im-zhou" and got["im_reference"] == ch["approval"]["reference"] and got["user_id"] == "zhou.appr"
    admin = [e for e in call(st, "li.audit", "GET", "/api/events?event_type=admin&limit=50").json()["items"] if e.get("change_id") == cid and e["action"] == "change.approved"]
    assert admin[0]["im_channel"] == "demo-im" and admin[0]["signature"] == "已验证"
    # 再点一次、改点拒绝，都不改变结果
    assert st.im.press(card, "reject").json()["message"] == "已同意"
    assert change(st, cid)["status"] == "approved" and log(st, cid, "callback.duplicate")


def test_forged_and_misdirected_callbacks_are_dropped(demo):
    st, _ = demo
    n = len(st.im.cards)
    _, cid = submit(st)
    card = st.im.wait("im-zhou", n)
    assert st.im.press(card, "approve", key="wrong-key").status_code == 401
    assert st.im.press(card, "approve", at=time.time() - 400).status_code == 401
    assert st.im.press({**card, "token": card["token"][:-1] + ("0" if card["token"][-1] != "0" else "1")}, "approve").status_code == 401
    assert st.im.press(card, "ack").status_code == 401
    assert st.im.press(card, "approve", who="im-wu").json()["ok"] is False  # 别人代点
    assert httpx.post(st.url("control") + "/im/demo-im/callback", content=b"x" * 70_000, trust_env=False).status_code == 413
    assert httpx.post(st.url("control") + "/im/none/callback", content=b"{}", trust_env=False).status_code == 404
    assert change(st, cid)["status"] == "pending"
    state = call(st, "qian.sys", "GET", "/api/approval-settings").json()["channels"][0]["state"]
    assert state["bad_at"] and state["bad_reason"]
    rows = [e for e in call(st, "li.audit", "GET", "/api/events?event_type=approval&limit=200").json()["items"] if e["action"] == "callback.rejected"]
    assert any("签名不正确" in e["detail"] for e in rows) and any("不是收件人" in e["detail"] for e in rows)
    before = len(rows)
    for _ in range(20):  # 刷伪造请求不会刷爆审计
        st.im.press(card, "approve", key="wrong-key")
    rows = [e for e in call(st, "li.audit", "GET", "/api/events?event_type=approval&limit=200").json()["items"] if e["action"] == "callback.rejected"]
    assert len(rows) == before
    assert st.im.press(card, "reject").json()["message"] == "已拒绝" and change(st, cid)["status"] == "rejected"


def test_timeout_escalates_then_counts_as_rejected(demo):
    st, _ = demo
    n = len(st.im.cards)
    rid, cid = submit(st)
    st.im.wait("im-zhou", n)
    overdue(st, cid)
    second = st.im.wait("im-wu", n)
    assert log(st, cid, "escalate") and change(st, cid)["approval"]["now"] == "A 岗"
    overdue(st, cid)
    assert change(st, cid)["status"] == "timeout" and log(st, cid, "timeout")
    r = st.im.press(second, "approve").json()
    assert r["ok"] is False and "已经处理过" in r["message"] and change(st, cid)["status"] == "timeout"
    stage = next(v for v in call(st, "sun.sec", "GET", f"/api/rules/{rid}/versions").json() if v["version"] == 1)["stage"]
    assert stage == "rejected"


def test_first_approver_can_still_answer_after_escalation(demo):
    st, _ = demo
    n = len(st.im.cards)
    _, cid = submit(st)
    first = st.im.wait("im-zhou", n)
    overdue(st, cid)
    second = st.im.wait("im-wu", n)
    assert st.im.press(first, "approve").json()["ok"]
    assert st.im.press(second, "reject").json()["ok"] is False and change(st, cid)["status"] == "approved"


def test_console_decision_closes_the_card(demo):
    st, _ = demo
    n = len(st.im.cards)
    _, cid = submit(st)
    card = st.im.wait("im-zhou", n)
    assert call(st, "wu.appr", "POST", f"/api/changes/{cid}/decision", json={"approve": False, "comment": "控制台驳回"}).status_code == 200
    assert st.im.press(card, "approve").json()["ok"] is False and change(st, cid)["status"] == "rejected"


def test_author_is_never_asked_to_approve(demo):
    """修改人或提交人排在第一位时跳过，推给下一个人。"""
    st, _ = demo
    store, n = st.services["control"].app.state.store, len(st.im.cards)
    me = {"id": "zhou.appr", "name": "周衡", "roles": ["secadmin", "approver"]}
    rid = "c1.im-self"
    with store.write() as c:
        v = service.propose(store, c, Rule(id=rid, name="自己写的规则", checkpoint="C1", kind="content", categories=["pii"], action="redact", scope={"apps": ["A5"]}), me, "测试")["version"]
        service.save_report(store, c, rid, v, {"status": "passed", "started_at": "", "destroyed_at": "", "rows": [], "hit_rate": None, "false_rate": None, "notes": []}, me, "gate", [])
        service.start_shadow(store, c, rid, v, me)
        cid = service.submit(store, c, rid, v, {"id": "sun.sec", "name": "孙岚", "roles": ["secadmin"]}, "代为提交")
    card = st.im.wait("im-wu", n)
    assert log(st, cid, "skip") and not [x for x in st.im.cards[n:] if x["to"] == "im-zhou"]
    assert st.im.press(card, "reject").json()["ok"]


def test_im_down_degrades_to_mail_and_console(demo):
    st, _ = demo
    h = {"Authorization": f"Bearer {st.settings.scim_token}"}
    u = httpx.post(st.url("control") + "/scim/v2/Users", headers=h, trust_env=False, json={"userName": "zhou.appr", "displayName": "周衡", "active": True, "emails": [{"value": "zhou@hengyuan.example", "primary": True}]})
    assert u.status_code == 201
    m, st.im.down = len(st.im.mails), True
    try:
        _, cid = submit(st)
        until(lambda: log(st, cid, "degrade"))
        got = until(lambda: [x for x in st.im.mails[m:] if x["to"] == ["zhou@hengyuan.example"]])
        assert "待审批" in got[0]["subject"]
        assert "集团 IM（演示）" in call(st, "zhou.appr", "GET", "/api/overview").json()["channels_down"]
        assert any(a["title"] == "通知通道不可用" for a in call(st, "sun.sec", "GET", "/api/alerts").json())
        assert change(st, cid)["approval"]["degraded"]
        # 控制台待办照常可以审批
        assert call(st, "zhou.appr", "POST", f"/api/changes/{cid}/decision", json={"approve": True}).status_code == 200
    finally:
        st.im.down = False
    assert call(st, "qian.sys", "POST", CH + "/check").json()["ok"]
    assert call(st, "zhou.appr", "GET", "/api/overview").json()["channels_down"] == []
    httpx.delete(st.url("control") + f"/scim/v2/Users/{u.json()['id']}", headers=h, trust_env=False)


def test_disabled_approver_is_refused(demo):
    """身份系统里禁用的人，手里还有没点的卡片也不算数。（上一个用例已经把周衡删掉）"""
    st, _ = demo
    store, n = st.services["control"].app.state.store, len(st.im.cards)
    with store.read() as c:
        assert not c.execute(select(db.users.c.active).where(db.users.c.user_name == "zhou.appr")).scalar()
    _, cid = submit(st)
    card = st.im.wait("im-wu", n)
    assert any("禁用" in x["detail"] for x in log(st, cid, "skip"))
    with store.write() as c:
        c.execute(db.users.insert().values(id="wu-1", user_name="wu.appr", display_name="吴宁", emails=[], active=False, deleted=False))
    r = st.im.press(card, "approve").json()
    assert r["ok"] is False and "禁用" in r["message"] and change(st, cid)["status"] == "pending"
    with store.write() as c:
        c.execute(db.users.delete().where(db.users.c.user_name.in_(["wu.appr", "zhou.appr"])))
    assert st.im.press(card, "reject").json()["ok"]


def test_directory_check(demo):
    st, _ = demo
    assert call(st, "sun.sec", "PUT", "/api/approval-settings/rule_change", json={**ROUTE, "directory_check": True}).status_code == 200
    try:
        n = len(st.im.cards)
        _, cid = submit(st)
        r = st.im.press(st.im.wait("im-zhou", n), "approve").json()
        assert r["ok"] is False and "员工目录" in r["message"]
        assert call(st, "zhou.appr", "POST", f"/api/changes/{cid}/decision", json={"approve": False}).status_code == 200
    finally:
        call(st, "sun.sec", "PUT", "/api/approval-settings/rule_change", json=ROUTE)


def test_binding_needs_the_person_in_im(demo):
    """安全管理员不能替别人填 IM 账号：绑定要本人登录，并在 IM 里点一下。"""
    st, _ = demo
    n = len(st.im.cards)
    assert call(st, "sun.sec", "PUT", "/api/approval-settings/rule_change", json={**ROUTE, "levels": [{"title": "主负责人", "user_id": "sun.sec"}]}).status_code == 422
    assert call(st, "sun.sec", "POST", CH + "/test", json={"im_user": "im-zhou"}).status_code == 409  # 已经是别人的
    assert call(st, "sun.sec", "POST", CH + "/test", json={"im_user": "nobody"}).status_code == 502
    assert call(st, "sun.sec", "POST", CH + "/test", json={"im_user": "im-sun"}).status_code == 200
    bound = lambda: {b["user_id"]: b for b in call(st, "sun.sec", "GET", "/api/approval-settings").json()["bindings"]}  # noqa: E731
    assert "sun.sec" not in bound()  # 还没点
    assert st.im.press(st.im.wait("im-sun", n), "approve").json()["ok"]
    assert bound()["sun.sec"]["approver"] is False  # 没有审批人角色，绑了也不能当审批人
    assert call(st, "sun.sec", "PUT", "/api/approval-settings/rule_change", json={**ROUTE, "levels": [{"title": "主负责人", "user_id": "sun.sec"}]}).status_code == 422
    assert call(st, "zhao.op", "DELETE", CH + "/bindings/sun.sec").status_code == 403
    assert call(st, "sun.sec", "DELETE", CH + "/bindings/sun.sec").status_code == 200


def test_one_im_account_cannot_become_two_people(demo):
    """两个人都在对方绑定之前给同一个 IM 账号发了卡片：只有先点的那张算数。"""
    st, _ = demo
    try:
        cards = []
        for who in ("sun.sec", "zhao.op"):
            n = len(st.im.cards)
            assert call(st, who, "POST", CH + "/test", json={"im_user": "im-sun"}).status_code == 200
            cards.append(st.im.wait("im-sun", n))
        assert st.im.press(cards[0], "approve").json()["ok"]
        r = st.im.press(cards[1], "approve").json()
        assert r["ok"] is False and "已经绑定给" in r["message"]
        assert [b["user_id"] for b in call(st, "sun.sec", "GET", "/api/approval-settings").json()["bindings"] if b["im_user"] == "im-sun"] == ["sun.sec"]
    finally:
        call(st, "sun.sec", "DELETE", CH + "/bindings/sun.sec")


def test_old_test_cards_cannot_restore_a_removed_binding(demo):
    st, _ = demo
    store = st.services["control"].app.state.store

    def send():
        n = len(st.im.cards)
        assert call(st, "wu.appr", "POST", CH + "/test", json={"im_user": "im-wu"}).status_code == 200
        return st.im.wait("im-wu", n)
    bound = lambda: any(b["user_id"] == "wu.appr" for b in call(st, "sun.sec", "GET", "/api/approval-settings").json()["bindings"])  # noqa: E731
    try:
        old = send()
        assert call(st, "sun.sec", "DELETE", CH + "/bindings/wu.appr").status_code == 200
        assert st.im.press(old, "approve").json()["ok"] is False and not bound()
        late = send()
        with store.write() as c:
            c.execute(update(db.deliveries).where(db.deliveries.c.id == late["token"][:32]).values(created_at="2020-01-01T00:00:00+00:00"))
        assert st.im.press(late, "approve").json()["ok"] is False and not bound()
        first, second = send(), send()
        assert st.im.press(first, "approve").json()["ok"] is False  # 重发后旧的作废
    finally:
        assert st.im.press(second, "approve").json()["ok"] and bound()


def test_first_bad_callback_on_a_new_channel(demo):
    """刚接入、还没推送过的通道收到伪造回调，也要正常拒绝并留痕。"""
    st, _ = demo
    doc = {"name": "新通道", "kind": "generic", "url": "https://x.example/push", "secret_ref": "vault:corp-vault/im-demo#secret"}
    assert call(st, "qian.sys", "PUT", "/api/im-channels/fresh", json=doc).status_code == 200
    try:
        assert httpx.post(st.url("control") + "/im/fresh/callback", content=b"{}", trust_env=False).status_code == 401
        ch = next(x for x in call(st, "qian.sys", "GET", "/api/approval-settings").json()["channels"] if x["id"] == "fresh")
        assert ch["state"]["bad_count"] == 1 and ch["state"]["bad_reason"] == "签名不正确"
    finally:
        call(st, "qian.sys", "DELETE", "/api/im-channels/fresh")


def test_changing_the_channel_voids_old_proofs(demo):
    st, _ = demo
    doc = {k: v for k, v in call(st, "qian.sys", "GET", "/api/approval-settings").json()["channels"][0].items() if k not in ("state", "callback_url")}
    try:
        assert call(st, "qian.sys", "PUT", CH, json={**doc, "url": st.url("im") + "/push?x=1"}).status_code == 200
        n = len(st.im.cards)
        _, cid = submit(st)
        card = st.im.wait("im-zhou", n)
        assert card["buttons"] == [] and card["token"] == "" and card["link"]  # 只给链接，不给按钮
        assert call(st, "wu.appr", "POST", f"/api/changes/{cid}/decision", json={"approve": False}).status_code == 200
    finally:
        call(st, "qian.sys", "PUT", CH, json=doc)
        for uid, im in (("zhou.appr", "im-zhou"), ("wu.appr", "im-wu"), ("qian.sys", "im-qian")):
            n = len(st.im.cards)
            call(st, uid, "POST", CH + "/test", json={"im_user": im})
            st.im.press(st.im.wait(im, n), "approve")


def test_link_mode_refuses_card_callbacks(demo):
    st, _ = demo
    doc = {k: v for k, v in call(st, "qian.sys", "GET", "/api/approval-settings").json()["channels"][0].items() if k not in ("state", "callback_url")}
    n = len(st.im.cards)
    _, cid = submit(st)
    card = st.im.wait("im-zhou", n)
    try:
        assert call(st, "qian.sys", "PUT", CH, json={**doc, "mode": "link"}).status_code == 200
        assert st.im.press(card, "approve").status_code == 401 and change(st, cid)["status"] == "pending"
    finally:
        call(st, "qian.sys", "PUT", CH, json=doc)
    assert st.im.press(card, "reject").json()["ok"]


def test_settings_permissions_and_validation(demo):
    st, _ = demo
    url = "/api/approval-settings/rule_change"
    assert call(st, "qian.sys", "PUT", url, json=ROUTE).status_code == 403  # 系统管理员管通道，安全管理员管审批
    assert call(st, "sun.sec", "PUT", CH, json={}).status_code == 403
    assert call(st, "sun.sec", "POST", "/api/mail/test", json={"to": "a@b.example"}).status_code == 403
    assert call(st, "chen.emp", "GET", "/api/approval-settings").status_code == 403
    assert call(st, "sun.sec", "PUT", url, json={**ROUTE, "cc": ["a@b.example\nBcc: x@y.example"]}).status_code == 422
    assert call(st, "sun.sec", "PUT", url, json={**ROUTE, "levels": ROUTE["levels"][:1] * 2}).status_code == 422
    assert call(st, "sun.sec", "PUT", url, json={**ROUTE, "timeout_minutes": 1}).status_code == 422
    assert call(st, "qian.sys", "DELETE", CH).status_code == 409
    assert call(st, "qian.sys", "PUT", "/api/im-channels/x", json={"name": "x", "kind": "generic", "url": "https://x.example", "secret_ref": "sk-plain-secret"}).status_code == 422
    assert call(st, "qian.sys", "PUT", "/api/im-channels/x", json={"name": "x", "kind": "generic", "url": "https://x.example", "secret_ref": "env:AIGS_HASH_KEY"}).status_code == 422
    m = len(st.im.mails)
    assert call(st, "qian.sys", "POST", "/api/mail/test", json={"to": "ops@hengyuan.example"}).status_code == 200
    assert st.im.mails[m]["to"] == ["ops@hengyuan.example"]


def test_recycled_channel_secret_stops_being_used(demo):
    st, _ = demo
    cred = next(x for x in call(st, "sun.sec", "GET", "/api/identity").json()["credentials"] if x["ref"].endswith("im-demo#secret"))
    assert cred["used_by"] == [{"kind": "channel", "id": "demo-im", "owner": ""}]
    call(st, "sun.sec", "POST", f"/api/credentials/{cred['id']}/check")
    assert call(st, "sun.sec", "POST", f"/api/credentials/{cred['id']}/recycle", json={"reason": "演练"}).status_code == 200
    r = call(st, "qian.sys", "POST", CH + "/check").json()
    assert not r["ok"] and "已停用" in r["detail"]
    st.vault.put("aigs/im-demo", secret="rotated-im-secret-01")
    assert call(st, "sun.sec", "POST", f"/api/credentials/{cred['id']}/check").json()["verified"] == "rotated"
    assert call(st, "sun.sec", "POST", f"/api/credentials/{cred['id']}/confirm", json={"reuse": True}).status_code == 200
    assert call(st, "qian.sys", "POST", CH + "/check").json()["ok"]


def test_owner_notice_goes_to_owner_or_default(demo):
    st, _ = demo
    store, n, m = st.services["control"].app.state.store, len(st.im.cards), len(st.im.mails)
    with store.write() as c:
        c.execute(db.users.insert().values(id="own-1", user_name="owner.x", display_name="负责人甲", emails=["owner@hengyuan.example"], active=True, deleted=False))
        nhi.notice(store, c, "凭据到期或需要轮换", "测试凭据 A", "快到期", owner="负责人甲")
        nhi.notice(store, c, "凭据到期或需要轮换", "测试凭据 B", "快到期", owner="某部门")
        nhi.notice(store, c, "凭据到期或需要轮换", "测试凭据 B", "快到期", owner="某部门")
    until(lambda: len(st.im.mails) >= m + 2)
    time.sleep(1.5)
    assert sorted(x["to"][0] for x in st.im.mails[m:]) == ["owner@hengyuan.example", "secops@hengyuan.example"]  # 同一件事只发一次
    assert len([x for x in st.im.cards[n:] if x["to"] == "im-qian" and not x["buttons"]]) == 2


def test_without_route_console_approval_is_unchanged(demo):
    st, _ = demo
    assert call(st, "sun.sec", "PUT", "/api/approval-settings/rule_change", json={**ROUTE, "enabled": False}).status_code == 200
    try:
        n = len(st.im.cards)
        _, cid = submit(st)
        time.sleep(1.5)
        assert len(st.im.cards) == n and change(st, cid)["approval"] is None
        assert call(st, "zhou.appr", "POST", f"/api/changes/{cid}/decision", json={"approve": True}).status_code == 200
    finally:
        call(st, "sun.sec", "PUT", "/api/approval-settings/rule_change", json=ROUTE)


def test_text_is_withheld_when_it_cannot_be_checked(demo):
    """检测引擎不可用时，卡片和邮件不带正文，只留链接。"""
    st, _ = demo
    n = len(st.im.cards)
    st.services["detection"].stop()
    try:
        with st.services["control"].app.state.store.write() as c:
            nhi.notice(st.services["control"].app.state.store, c, "测试提醒", "对象甲", "电话 13812345678")
        card = st.im.wait("im-qian", n)
    finally:
        st.services["detection"].start()
    assert "13812345678" not in json.dumps(card) and "到控制台查看" in card["facts"][1]["value"] and card["link"]


@pytest.mark.parametrize("path", ["/api/approval-settings", "/api/changes"])
def test_no_secret_or_card_token_in_api(demo, path):
    st, _ = demo
    text = call(st, "qian.sys", "GET", path).text
    assert st.im.key() not in text and not any(x["token"] and x["token"] in text for x in st.im.cards)
