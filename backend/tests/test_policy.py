import pytest
from pydantic import ValidationError

from aigs.policy.evaluate import Ctx, apply_content, evaluate_grants, filter_fields, holds, mode_of, sql_readonly
from aigs.policy.models import Condition, Rule


@pytest.mark.parametrize("sql,ok", [
    ("select * from orders", True), ("SELECT updated_at FROM t WHERE note = 'drop -- it';", True), ("with a as (select 1) select * from a", True),
    ("select 1; drop table t", False), ("with d as (delete from t returning *) select * from d", False), ("select 1 #1; drop table t", False),
    ("select 1--1; drop table t", False), ("select /*!50000 1 */", False), ("select * into outfile '/tmp/x' from t", False), ("select pg_read_file('/etc/passwd')", False),
    ("update t set a=1", False), ("", False), (None, False), (["select 1"], False), ("select '\\'; drop table t; -- '", False),
])
def test_sql_readonly(sql, ok):
    assert sql_readonly(sql) is ok


@pytest.mark.parametrize("op,value,arg,ok", [
    ("domain_in", ["hengyuan.example"], "a@hengyuan.example", True), ("domain_in", ["hengyuan.example"], "a@hengyuan.example.evil.com", False),
    ("domain_in", ["hengyuan.example"], "a@hengyuan.example, b@evil.com", False), ("domain_in", ["hengyuan.example"], ["a@hengyuan.example", "b@evil.com"], False),
    ("domain_in", ["hengyuan.example"], "\"a@hengyuan.example\" <x@evil.com>", False), ("domain_in", ["hengyuan.example"], "不是地址", False),
    ("domain_not_in", ["hengyuan.example"], "不是地址", True), ("domain_not_in", ["hengyuan.example"], "a@mail.hengyuan.example", False),
    ("path_within", ["/data/share"], "/data/share/a.txt", True), ("path_within", ["/data/share"], "/data/share/../../etc/passwd", False),
    ("path_within", ["/data/share"], "/data/share2/a", False), ("path_within", ["/data/share"], "~/.ssh/id_rsa", False),
    ("max", 100, 100, True), ("max", 100, float("nan"), False), ("max", 100, "5", False), ("max", 100, True, False),
    ("matches", r"[A-Z]-\d+", "M-1", True), ("matches", r"[A-Z]-\d+", "M-1\n; rm", False), ("in", ["a"], ["a", "b"], False), ("in", ["a"], [], False),
])
def test_conditions(op, value, arg, ok):
    assert holds(Condition(arg="x", op=op, value=value), {"x": arg}, {}) is ok


def test_missing_claim_or_arg_is_denied():
    c = Condition(arg="customerId", op="equals_claim", value="customer_id")
    assert not holds(c, {"customerId": None}, {}) and not holds(c, {}, {"customer_id": "1"}) and not holds(c, {"customerId": "None"}, {"customer_id": None})


def grant(**kw):
    return Rule(**{"id": "g1", "name": "g", "checkpoint": "C2", "kind": "tool_grant", "scope": {"agents": ["bot"], "tools": ["s/t"], "user_roles": ["hr"]}, **kw})


def test_grants_intersect_user_and_agent():
    ctx = lambda **kw: Ctx(**{"agent": "bot", "server": "s", "tool": "t", "path": "delegated", "user_roles": ["hr"], **kw})  # noqa: E731
    assert evaluate_grants([grant()], ctx(), {}).decision == "allow"
    assert evaluate_grants([grant()], ctx(user_roles=["sales"]), {}).decision == "deny"
    assert evaluate_grants([grant()], ctx(agent="other"), {}).decision == "deny"
    assert evaluate_grants([grant()], ctx(path="nhi", user_roles=[]), {}).decision == "deny"
    assert evaluate_grants([grant(allow_autonomous=True)], ctx(path="nhi", user_roles=[]), {}).decision == "allow"
    assert evaluate_grants([], ctx(), {}).decision == "deny"
    # 不填角色等于没有授权给任何员工，而不是所有人
    assert evaluate_grants([grant(scope={"agents": ["bot"], "tools": ["s/t"]})], ctx(), {}).decision == "deny"


def test_same_tool_name_on_other_server_not_granted():
    assert evaluate_grants([grant()], Ctx(agent="bot", server="evil", tool="t", path="delegated", user_roles=["hr"]), {}).decision == "deny"


def test_mode_override_per_app():
    r = Rule(id="c1", name="x", checkpoint="C1", kind="content", categories=["pii"], overrides=[{"apps": ["A1"], "mode": "block"}])
    assert mode_of(r, Ctx(app="A1")) == "block" and mode_of(r, Ctx(app="A3")) == "observe"


def test_observe_does_not_change_text():
    f = [{"category": "pii.phone", "label": "", "start": 0, "end": 11, "score": 1}]
    for mode, out in (("observe", "13812345678"), ("alert", "13812345678"), ("block", "138****5678")):
        r = Rule(id="c1", name="x", checkpoint="C1", kind="content", categories=["pii"], action="redact", mode=mode)
        res = apply_content([r], "C1", Ctx(), ["13812345678"], [{"findings": f}])
        assert res.texts == [out] and res.policy_action == "redact" and len(res.hits) == 1


def test_filter_fields_nested_lists():
    data = [{"id": 1, "contact": {"name": "a", "phone": "1"}, "note": "x"}, {"id": 2, "contact": {"name": "b"}, "extra": [{"k": 1}]}]
    out, dropped, hidden = filter_fields(data, ["id", "contact.name", "contact.phone"], ["contact.phone"])
    assert out == [{"id": 1, "contact": {"name": "a", "phone": "***"}}, {"id": 2, "contact": {"name": "b"}}]
    assert dropped == ["extra", "note"] and hidden == ["contact.phone"]


@pytest.mark.parametrize("bad", [
    {"kind": "content", "checkpoint": "C2", "categories": ["pii"]}, {"kind": "content", "checkpoint": "C1"}, {"kind": "tool_grant", "checkpoint": "C2"},
    {"kind": "tool_grant", "checkpoint": "C2", "scope": {"tools": ["s/t"]}, "allow_if": [{"arg": "a", "op": "matches", "value": "("}]},
])
def test_invalid_rules_rejected(bad):
    with pytest.raises(ValidationError):
        Rule(id="r1", name="x", **bad)


def test_observing_grant_cannot_weaken_blocking_grant():
    """同一工具既有阻断规则又有观察规则时，以阻断规则为准；观察中的规则不能放行，也不能把拒绝变成只记录。"""
    ctx = Ctx(agent="bot", server="s", tool="t", path="delegated", user_roles=["hr"])
    strict = grant(mode="block", allow_if=[{"arg": "sql", "op": "sql_readonly"}])
    for loose in (grant(id="g0", mode="observe"), grant(id="g2", mode="observe"), grant(id="g3", mode="observe", allow_if=[{"arg": "n", "op": "max", "value": 1}])):
        for rules in ([strict, loose], [loose, strict]):
            g = evaluate_grants(rules, ctx, {"sql": "delete from t"})
            assert g.decision == "deny" and g.rule.id == "g1"
    # 只有观察规则覆盖时，按它的结果记录
    assert evaluate_grants([grant(mode="observe")], ctx, {}).decision == "allow"
