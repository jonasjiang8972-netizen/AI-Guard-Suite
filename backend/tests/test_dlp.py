"""DLP 分级、处置、识别库（FR-53，网关范围）。"""
import io
import time

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from aigs.control import db, dlp
from aigs.demo.clients import chat
from aigs.detection.content_types import marked, source_code
from aigs.detection.engine import Engine
from aigs.policy.dlp import BUILTIN, TEMPLATES, Dlp, Item, find, level_name
from tests.test_access import AUD, SEC, SYS
from tests.test_control import call
from tests.test_login import store_of
from tests.test_rollout import EMP, approve

STD = {"template": "standard", "mode": "block", "actions": TEMPLATES["standard"]["actions"]}
CODE = "def total(rows):\n    s = 0\n    for r in rows:\n        s += r['amount']\n    return s\n"
ITEM = {"id": "codename", "name": "项目代号", "type": "business", "level": 4, "values": ["青鸾计划"], "hit": "青鸾计划下周评审"}


# ---------- 识别 ----------

@pytest.mark.parametrize("text, hit", [
    (CODE, True), ("看看这段：\n" + CODE + "\n哪里慢？", True), ("SELECT id FROM orders;\nUPDATE orders SET paid = 1;\nCREATE TABLE t (id int);\nALTER TABLE t ADD c int;\nDELETE FROM t;", True),
    ("package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfmt.Println(1)\n}\n", True), ("请帮我写一个 for 循环的例子", False), ("name: a\nport: 80\nhost: x\ndebug: true\nlevel = 3", False),
    ("会议纪要\n1. 预算通过（含税）\n2. 下周一开会（线上）\n3. 张三负责\n4. 李四协助", False), ("for more details see below\nif you need help: call us\nreturn the form by Friday\nclass starts at 9\nimport duties apply", False),
])
def test_source_code(text, hit):
    assert bool(source_code(text)) is hit


@pytest.mark.parametrize("text, hit", [
    ("【机密】2027 年定价策略", True), ("密级：秘密\n正文", True), ("社外秘\n来期の価格表", True), ("CONFIDENTIAL\nPricing 2027", True), ("Strictly confidential - do not distribute", True), ("内部资料，严禁外传", True),
    ("什么样的文件算机密？", False), ("请对这件事保密", False), ("The confidential nature of the talks was noted.", False), ("机密计算是一种保护数据的技术", False), ("秘密花园是一本书", False),
])
def test_marked_documents(text, hit):
    assert bool(marked(text)) is hit


def test_content_types_cannot_be_used_to_stall():
    for text in ("a = b\n" * 30_000, "(" * 100_000, "x" * 100_000, "def f(\n" * 20_000, "if " * 60_000, "机密" * 50_000):
        began = time.perf_counter()
        source_code(text), marked(text)
        assert time.perf_counter() - began < 1, text[:10]


# ---------- 配置 ----------

def test_levels_become_rules():
    d = Dlp(**STD, items=[ITEM], version=3)
    rules = {r.id: r for r in d.rules()}
    assert rules["dlp.c1.l3"].action == "redact" and rules["dlp.c1.l3"].mode == "block" and "pii.phone" in rules["dlp.c1.l3"].categories
    assert rules["dlp.c4.l4"].action == "deny" and {"secret.api_key", "dlp.codename"} <= set(rules["dlp.c4.l4"].categories) and rules["dlp.c4.l4"].version == 3
    assert rules["dlp.c3.l2"].action == "log" and rules["dlp.c3.l2"].mode == "observe"
    assert all(r.mode == "observe" for r in d.model_copy(update={"mode": "observe"}).rules())
    # 每个内置类别都归到某一级，不会漏
    assert {c for r in d.rules() if r.checkpoint == "C1" for c in r.categories} == {*BUILTIN, "dlp.codename"}
    moved = Dlp(**STD, levels={"pii.phone": 4}).rules()
    assert "pii.phone" in next(r for r in moved if r.id == "dlp.c1.l4").categories
    assert level_name("dlp.c1.l4") == "机密" and level_name("c1.x") == ""
    five = Dlp(grades=5, actions={"5": ["block"]}, items=[{**ITEM, "level": 5}])
    assert next(r for r in five.rules() if r.id == "dlp.c1.l5").categories == ["dlp.codename"]


@pytest.mark.parametrize("bad, why", [
    ({"levels": {"pii.unknown": 3}}, "没有这个识别类别"), ({"levels": {"pii.phone": 5}}, "级别只能是"), ({"actions": {"5": ["block"]}}, "级别只能是"), ({"actions": {"1": ["redact"]}}, "公开级"),
    ({"window": 30, "overlap": 30}, "重叠"), ({"items": [ITEM, ITEM]}, "重复"), ({"items": [{**ITEM, "hit": "没有关键词"}]}, "认不出自己的样例"), ({"items": [{**ITEM, "miss": "青鸾计划"}]}, "不该命中"),
    ({"items": [{**ITEM, "method": "regex", "values": ["a*"], "hit": "a"}]}, "空内容"), ({"items": [{**ITEM, "method": "regex", "values": ["(ab"], "hit": "ab"}]}, "不正确"),
    ({"items": [{**ITEM, "method": "regex", "values": [r"(a|a)*b|青鸾"], "hit": "青鸾"}]}, "太慢"),
])
def test_bad_config_is_refused(bad, why):
    with pytest.raises(ValidationError, match=why):
        Dlp(**{**STD, **bad})


def test_import_reports_the_line(tmp_path):
    md = dlp.template("md").decode() + "| bad | 名称 | 个人信息 | 敏感 | 关键词 |  | x |  |\n| ok-2 | 二 | 个人信息 | 顶级 | 关键词 | 甲乙 | 甲乙 |  |\n| a b | 三 | 客户自定义 | 敏感 | 关键词 | 甲乙 | 甲乙 |  |\n"
    good, bad = dlp.parse_rows(dlp.read_markdown(md))
    assert [x["id"] for x in good] == ["project-codename", "contract-no"] and good[0]["values"] == ["青鸾计划", "Project Falcon"]
    assert [x.split("：")[0] for x in bad] == ["第 5 行", "第 6 行", "第 7 行"] and "关键词或正则" in bad[0] and "级别" in bad[1] and "编号" in bad[2]
    good2, bad2 = dlp.parse_rows(dlp.read_xlsx(dlp.template("xlsx")))
    assert good2 == good and not bad2
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(dlp.template("xlsx")))
    wb.active.append(["x1", "缺一项", "个人信息"])
    buf = io.BytesIO()
    wb.save(buf)
    assert dlp.parse_rows(dlp.read_xlsx(buf.getvalue()))[1][0].startswith("第 4 行：缺少级别、方式")
    with pytest.raises(Exception, match="Excel"):
        dlp.read_xlsx(b"not a zip")
    assert dlp.parse_rows(dlp.read_markdown("| 编号 |\n| --- |\n| r1 | 正则带竖线 | 客户自定义 | 敏感 | 正则 | AB\\|CD | xxCD |  |"))[0][0]["values"] == ["AB|CD"]


def test_find_goes_through_all_occurrences():
    i = Item(**ITEM)
    assert find(i, "青鸾计划和青鸾计划") == [(0, 4), (5, 9)]
    assert not [f for f in Engine([]).rules("青鸾计划", {"sensitive"}, [])[0]]  # 客户的识别项不进检测引擎


async def test_long_keyword_does_not_leak_from_a_stream():
    """关键词比窗口还长时，也不能先放出前半截。"""
    from types import SimpleNamespace

    from aigs.detection.client import DetectionClient
    from aigs.gateway.ai import StreamScanner
    from aigs.policy.evaluate import Ctx
    word = "".join(chr(0x4E00 + n * 7) for n in range(100))
    d = Dlp(**STD, items=[{"id": "long", "name": "长关键词", "level": 4, "values": [word], "hit": word}, {"id": "no", "name": "编号", "level": 4, "method": "regex", "values": [r"HT-\d{40}"], "hit": "HT-" + "1" * 40}])
    client = DetectionClient("http://x", "t", 1000, 3, 5)
    client.items, client.reach = d.items, max(i.reach for i in d.items)
    assert client.reach == 100

    async def detect(texts, *a, **k):
        data = {"items": [{"id": "0", "findings": [], "languages": []}], "status": "ok"}
        client._own(texts, data)
        return data
    rules = d.rules()
    rt = SimpleNamespace(settings=SimpleNamespace(stream_window=50, stream_overlap=20), policy=SimpleNamespace(rules=rules, all_rules=rules, bundle=SimpleNamespace(dlp={"window": 50, "overlap": 20})),
                         detection=SimpleNamespace(detect=detect, reach=client.reach), shadow=SimpleNamespace(rules=lambda *_: []))
    s, out, text = StreamScanner(SimpleNamespace(rt=rt), Ctx(), "open"), "", "前面是正常的话。" * 10 + word + "后面。"
    for i in range(0, len(text), 10):
        out += await s.push(text[i:i + 10])
    out += await s.finish()
    assert s.stopped and word[:5] not in out


def test_redact_with_alert_raises_an_alert(demo):
    """宽松和严格模板里有“脱敏并告警”：脱敏照做，告警也要有。"""
    st, _ = demo
    rules = {r.id: r for r in Dlp(template="loose", mode="block", actions=TEMPLATES["loose"]["actions"]).rules()}
    assert rules["dlp.c4.l4"].action == "redact" and rules["dlp.c4.l4"].mode == "block" and rules["dlp.c4.l4"].alert and not rules["dlp.c4.l3"].alert
    from aigs.control import service
    from aigs.policy.evaluate import Ctx, apply_content
    res = apply_content(list(rules.values()), "C4", Ctx(), ["sk-abc"], [{"findings": [{"category": "secret.api_key", "label": "k", "score": 1, "start": 0, "end": 6}]}])
    assert res.action == "redact" and res.hits[0]["alert"]
    store, h = store_of(st), res.hits[0]
    service.ingest(store, [{"id": "a1" * 16, "ts": "2027-01-02T00:00:00+00:00", "event_type": "checkpoint", "checkpoint": "C4", "decision": "redact", "effect": "modified", "mode": "block", "rule_id": h["rule_id"], "rule_name": h["rule_name"], "app_id": "ZZ", "hits": [h]}])
    with store.read() as c:
        assert c.execute(select(db.alerts.c.rule_id).where(db.alerts.c.app_id == "ZZ")).scalars().all() == ["dlp.c4.l4"]


# ---------- 端到端 ----------

def submit(st, config, who=SEC, **k):
    return call(st, who, "POST", "/api/dlp", json={"config": config, "reason": "按分级要求设置", **k})


def test_dlp_end_to_end(demo):
    st, keys = demo
    say = lambda text, app="A3", who=EMP: chat(st, keys[app], text, user=who)  # noqa: E731
    last = lambda: st.llm.last if hasattr(st, "llm") else None  # noqa: E731
    assert call(st, SEC, "GET", "/api/dlp").json()["config"] is None
    assert submit(st, STD, SYS).status_code == 403
    cid = submit(st, {**STD, "items": [ITEM], "window": 60, "overlap": 25, "daily_limit": 3}).json()["change_id"]
    assert submit(st, STD).status_code == 409 and call(st, SEC, "GET", "/api/dlp").json()["pending"]
    row = next(x for x in call(st, "zhou.appr", "GET", "/api/changes").json() if x["id"] == cid)
    assert ["机密级", "没有 → 阻断、告警"] in row["facts"] and any("新增 1" in v for _, v in row["facts"])
    st.sync()
    assert "x-aigs-event-id" not in say("青鸾计划下周评审").headers
    assert approve(st, cid).status_code == 200
    st.sync()
    ai = st.services["ai"].app.apps["main"].state.gw.rt
    assert [i.id for i in ai.detection.items] == ["codename"] and ai.policy.bundle.dlp["window"] == 60
    assert "x-aigs-event-id" in say("青\u200b鸾计划下周评审").headers and "x-aigs-event-id" in say("【机密】定价表").headers
    assert "x-aigs-event-id" not in say("联系电话 13800001234").headers and "x-aigs-event-id" not in say(CODE).headers
    assert last() is None or "13800001234" not in str(last())
    # 事件里看得到级别，片段已经打码
    store = store_of(st)
    for _ in range(50):
        with store.read() as c:
            rows = c.execute(select(db.events.c.payload).where(db.events.c.rule_id == "dlp.c1.l4")).scalars().all()
        if len(rows) >= 2:
            break
        time.sleep(0.1)
    assert len(rows) >= 2 and not any("青鸾" in r or "定价表" in r for r in rows)
    # 同一个人累计到预警线，只报一次
    say("【机密】定价表二")
    say("【机密】定价表三")
    for _ in range(50):
        with store.read() as c:
            warn = c.execute(select(db.alerts.c.count).where(db.alerts.c.title == "同一个人多次命中 DLP")).scalars().all()
        if warn:
            break
        time.sleep(0.1)
    assert warn == [1]
    # 试一试：不保存
    r = call(st, AUD, "POST", "/api/dlp/try", json={"config": {**STD, "items": [ITEM]}, "text": "电话 13800001234"}).json()
    assert r["hits"][0]["level"] == "敏感" and not r["blocked"] and "13800001234" not in r["text"]
    assert call(st, AUD, "POST", "/api/dlp/try", json={"config": {**STD, "items": [ITEM]}, "text": "青鸾计划"}).json()["blocked"]
    # 一键退回观察：立即生效，提交中的旧改动不能再批
    cid = submit(st, STD).json()["change_id"]
    assert call(st, SYS, "POST", "/api/dlp/observe", json={"reason": "误拦太多"}).status_code == 200
    st.sync()
    assert "x-aigs-event-id" not in say("青鸾计划下周评审").headers
    assert approve(st, cid).status_code == 409 and approve(st, cid, False).status_code == 200
    log = call(st, AUD, "GET", "/api/dlp").json()["log"]
    assert [x["how"][:4] for x in log] == ["一键退回", "流程审批"]
    with store.write() as c:
        c.execute(db.settings.delete().where(db.settings.c.id == "dlp"))
        store.bump(c)
    st.sync()


def test_import_endpoint(demo):
    st, _ = demo
    t = call(st, SEC, "GET", "/api/dlp/template.xlsx")
    assert t.status_code == 200 and t.content[:2] == b"PK" and call(st, SEC, "GET", "/api/dlp/template.exe").status_code == 404
    up = lambda raw, kind, who=SEC: call(st, who, "POST", f"/api/dlp/parse?kind={kind}", content=raw)  # noqa: E731
    assert len(up(t.content, "xlsx").json()["items"]) == 2 and up(t.content, "xlsx", AUD).status_code == 403
    assert up(b"x" * 1_000_001, "md").status_code == 413 and up(b"\xff\xfe\x00", "md").status_code == 422 and "模板" in up(b"hello", "md").json()["errors"][0]
