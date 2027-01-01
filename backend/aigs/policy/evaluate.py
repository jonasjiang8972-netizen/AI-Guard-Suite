"""策略判定。全部在内存里完成，不访问网络。"""
import json
import posixpath
import re
from dataclasses import dataclass, field

from ..detection.masking import mask
from .models import Condition, Mode, Rule, Scope

RANK = {"log": 0, "redact": 1, "strip": 2, "drop": 3, "deny": 4}


@dataclass
class Ctx:
    app: str = ""
    agent: str = ""
    server: str = ""
    tool: str = ""
    user_roles: list[str] = field(default_factory=list)
    destination: str = ""
    claims: dict = field(default_factory=dict)
    path: str = ""


def _in(wanted: list[str], value: str) -> bool:
    return not wanted or value in wanted


def scope_matches(s: Scope, c: Ctx, roles: bool = True) -> bool:
    return (
        _in(s.apps, c.app) and _in(s.agents, c.agent) and _in(s.servers, c.server)
        and (not s.tools or f"{c.server}/{c.tool}" in s.tools)
        and _in(s.destinations, c.destination)
        and (not roles or not s.user_roles or "*" in s.user_roles or bool(set(s.user_roles) & set(c.user_roles)))
    )


def mode_of(rule: Rule, c: Ctx) -> Mode:
    """同一条规则可以对 A1 阻断、对 A3 仍观察（FR-09）。取第一个匹配的覆盖项。"""
    for o in rule.overrides:
        if scope_matches(o, c):
            return o.mode
    return rule.mode


# ---------- C2：工具授权 ----------

def get_arg(args: dict, path: str):
    cur = args
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _as_list(v) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    if isinstance(v, str):
        return [x for x in re.split(r"[,;]\s*", v) if x]
    return [v]


def _domain(addr) -> str:
    """取收件地址的域名；解析不出来返回空串，空串不会落在任何白名单里。"""
    m = re.fullmatch(r"\s*(?:[^<>]*<)?[^@<>\s,;]+@([A-Za-z0-9.\-]+)>?\s*", str(addr))
    return m.group(1).lower().rstrip(".") if m else ""


def _domain_ok(addr, allowed: list) -> bool:
    d = _domain(addr)
    return bool(d) and any(d == a.lower() or d.endswith("." + a.lower()) for a in allowed)


_SQL_QUOTED = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"", re.S)
_SQL_WRITE = re.compile(
    r"\b(insert|update|delete|drop|alter|create|truncate|merge|replace|grant|revoke|call|exec|execute|into|copy|load|attach|"
    r"detach|pragma|vacuum|set|lock|rename|comment|do|handler|import|reindex|refresh|outfile|dumpfile|"
    r"pg_\w+|lo_\w+|xp_\w+|dblink\w*|nextval|setval|sleep|benchmark)\b", re.I)


def sql_readonly(sql) -> bool:
    """只放行单条 SELECT / WITH / SHOW / EXPLAIN。宁可错拦：认不出的一律当作写操作。

    各数据库对注释的解释不同（# 在 PostgreSQL 里是运算符，MySQL 的 -- 后面必须有空格，/*! */ 会被执行），
    攻击者可以借此藏住第二条语句，所以引号外出现任何注释符号都直接拒绝。
    """
    if not isinstance(sql, str) or "\\" in sql or "$$" in sql:
        return False
    bare = _SQL_QUOTED.sub(" ", sql).strip().rstrip(";").strip()
    if not bare or any(x in bare for x in (";", "'", '"', "--", "/*", "#")):
        return False
    return bool(re.match(r"(select|with|show|explain|describe|desc)\b", bare, re.I)) and not _SQL_WRITE.search(bare)


def _within(path, roots: list) -> bool:
    if not isinstance(path, str) or not path or "\x00" in path or "%2e" in path.lower():
        return False
    p = path.replace("\\", "/")
    if p.startswith("~") or re.match(r"^[A-Za-z]:", p):
        return False
    norm = posixpath.normpath(p)
    if norm.startswith(".."):
        return False
    return any(norm == posixpath.normpath(r) or norm.startswith(posixpath.normpath(r).rstrip("/") + "/") for r in roots)


def holds(c: Condition, args: dict, claims: dict) -> bool:
    v = get_arg(args, c.arg)
    if c.op == "exists":
        return (v is not None) == (c.value is not False)
    if v is None:
        # 缺参数时：白名单类条件视为不满足（默认拒绝），"不在名单"类条件视为满足（需要确认）
        return c.op in ("not_in", "domain_not_in")
    if c.op == "equals_claim":
        want = claims.get(str(c.value))
        return want is not None and not isinstance(v, dict | list) and str(v) == str(want)
    if c.op == "in":
        return bool(_as_list(v)) and all(x in c.value for x in _as_list(v))
    if c.op == "not_in":
        return any(x not in c.value for x in _as_list(v)) or not _as_list(v)
    if c.op == "matches":
        return isinstance(v, str) and re.fullmatch(str(c.value), v) is not None
    if c.op in ("max", "min"):
        if isinstance(v, bool) or not isinstance(v, int | float) or v != v:
            return False
        return v <= c.value if c.op == "max" else v >= c.value
    if c.op == "domain_in":
        return bool(_as_list(v)) and all(_domain_ok(x, c.value) for x in _as_list(v))
    if c.op == "domain_not_in":
        return not _as_list(v) or any(not _domain_ok(x, c.value) for x in _as_list(v))
    if c.op == "path_within":
        return bool(_as_list(v)) and all(_within(x, c.value) for x in (v if isinstance(v, list) else [v]))
    return c.op == "sql_readonly" and sql_readonly(v)


@dataclass
class Grant:
    decision: str  # allow | confirm | deny
    rule: Rule | None
    reason: str


_OP_TEXT = {
    "equals_claim": "不属于当前用户", "in": "不在允许范围", "matches": "格式不符合要求", "max": "超过上限", "min": "低于下限",
    "domain_in": "收件域名不在白名单", "path_within": "超出允许的目录", "sql_readonly": "不是只读查询", "exists": "缺少必填参数",
    "not_in": "在禁止清单里", "domain_not_in": "收件域名在禁止清单里",
}


def evaluate_grants(rules: list[Rule], c: Ctx, args: dict) -> Grant:
    """员工发起的调用要同时满足 Agent 授权和员工角色，即两者取交集（FR-16）。"""
    candidates = [r for r in rules if r.kind == "tool_grant" and r.enabled and scope_matches(r.scope, c, roles=False)]
    if not candidates:
        return Grant("deny", None, "没有给这个 Agent 授权此工具")
    # 已有阻断中的授权时，只由它们决定结果；还在观察或告警的规则不能改变真实判定
    enforced = [r for r in candidates if mode_of(r, c) == "block"]
    candidates = enforced or candidates
    failed: Grant | None = None
    confirm: Grant | None = None
    for r in candidates:
        if c.path == "delegated":
            if not ("*" in r.scope.user_roles or set(r.scope.user_roles) & set(c.user_roles)):
                failed = failed or Grant("deny", r, "发起人的角色无权使用此工具")
                continue
        elif not r.allow_autonomous:
            failed = failed or Grant("deny", r, "此工具不允许 Agent 自主调用")
            continue
        bad = next((x for x in r.allow_if if not holds(x, args, c.claims)), None)
        if bad:
            failed = Grant("deny", r, f"参数 {bad.arg} {_OP_TEXT[bad.op]}")
            continue
        hit = next((x for x in r.confirm_if if holds(x, args, c.claims)), None)
        if r.always_confirm or hit:
            confirm = confirm or Grant("confirm", r, f"参数 {hit.arg} 需要发起人确认" if hit else "高风险操作需要发起人确认")
            continue
        return Grant("allow", r, "授权通过")
    return confirm or failed or Grant("deny", None, "没有匹配的授权")


# ---------- C1 / C3 / C4：内容规则 ----------

def category_matches(wanted: list[str], category: str) -> bool:
    return any(category == w or category.startswith(w + ".") for w in wanted)


@dataclass
class ContentResult:
    texts: list[str]
    action: str = "log"  # 实际生效的最强处置
    policy_action: str = "log"  # 如果全部生效会怎样
    hits: list[dict] = field(default_factory=list)


def keywords_of(rules: list[Rule], checkpoint: str, c: Ctx) -> list[str]:
    return sorted({
        k for r in rules if r.kind == "content" and r.enabled and r.checkpoint == checkpoint and scope_matches(r.scope, c)
        for k in r.keywords
    })


STRIP_NOTE = "[AIGS：此处一段可疑内容已移除]"
_SENTENCE = re.compile(r"[。！？\n]|[.!?](?=\s|$)")


def _sentence_span(text: str, start: int, end: int) -> tuple[int, int]:
    """把命中处扩到整句，只删关键词会留下可执行的后半句。"""
    left = 0
    for m in _SENTENCE.finditer(text, 0, start):
        left = m.end()
    m = _SENTENCE.search(text, max(end - 1, 0))
    return left, (m.end() if m else len(text))


def _replace(text: str, spans: list[tuple[int, int, str]]) -> str:
    spans.sort()
    merged: list[list] = []
    for s, e, r in spans:
        if merged and s < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e, r])
    out, pos = [], 0
    for s, e, r in merged:
        out += [text[pos:s], r]
        pos = e
    return "".join(out) + text[pos:]


def apply_content(rules: list[Rule], checkpoint: str, c: Ctx, texts: list[str], detected: list[dict]) -> ContentResult:
    res = ContentResult(list(texts))
    active = [r for r in rules if r.kind == "content" and r.enabled and r.checkpoint == checkpoint and scope_matches(r.scope, c)]
    redact: dict[int, list] = {}
    strip: dict[int, list] = {}
    for r in active:
        mode = mode_of(r, c)
        found: list[tuple[int, dict]] = [
            (i, f) for i, item in enumerate(detected) for f in item["findings"]
            if (f["category"] == "internal.keyword" and f["label"] in r.keywords)
            or (f["category"] != "internal.keyword" and category_matches(r.categories, f["category"]) and f["score"] >= r.min_score)
        ]
        if not found:
            continue
        enforced = mode == "block" and r.action != "log"
        res.hits.append({
            "rule_id": r.id, "rule_name": r.name, "rule_version": r.version, "mode": mode, "action": r.action,
            "enforced": enforced, "severity": r.severity, "count": len(found),
            "categories": sorted({f["category"] for _, f in found}),
            "labels": sorted({f["label"] for _, f in found if f["category"] != "internal.keyword"})[:5],
        })
        if RANK[r.action] > RANK[res.policy_action]:
            res.policy_action = r.action
        if not enforced:
            continue
        if RANK[r.action] > RANK[res.action]:
            res.action = r.action
        for i, f in found:
            if r.action == "redact":
                redact.setdefault(i, []).append((f["start"], f["end"], mask(f["category"], texts[i][f["start"]:f["end"]])))
            elif r.action == "strip":
                strip.setdefault(i, []).append((*_sentence_span(texts[i], f["start"], f["end"]), STRIP_NOTE))
    for i in redact.keys() | strip.keys():
        # 剥离的范围包住脱敏的范围时以剥离为准
        s = strip.get(i, [])
        keep = [x for x in redact.get(i, []) if not any(a < x[1] and x[0] < b for a, b, _ in s)]
        res.texts[i] = _replace(texts[i], s + keep)
    return res


def masked_excerpt(text: str, findings: list[dict], limit: int = 120) -> str:
    """审计里的摘要：敏感内容先打码，再截取命中处附近的一小段。"""
    sens = [f for f in findings if f["category"].split(".")[0] in ("pii", "secret", "internal")]
    focus = min((f["start"] for f in findings), default=0)
    marked = _replace(text, [(f["start"], f["end"], mask(f["category"], text[f["start"]:f["end"]])) for f in sens])
    # 打码后长度会变，按命中前的脱敏文本长度重新定位
    before = _replace(text[:focus], [(f["start"], min(f["end"], focus), "***") for f in sens if f["start"] < focus])
    at = max(len(before) - 20, 0)
    cut = marked[at:at + limit].replace("\n", " ")
    return ("…" if at else "") + cut + ("…" if at + limit < len(marked) else "")


# ---------- C3：字段裁剪 ----------

def filter_fields(data, allowed: list[str], masked: list[str], prefix: str = "") -> tuple[object, list[str], list[str]]:
    """按字段路径裁剪；列表不计入路径。允许父字段等于允许它下面的全部字段。"""
    dropped: list[str] = []
    hidden: list[str] = []
    if isinstance(data, list):
        out = []
        for x in data:
            v, d, h = filter_fields(x, allowed, masked, prefix)
            out.append(v)
            dropped += d
            hidden += h
        return out, sorted(set(dropped)), sorted(set(hidden))
    if not isinstance(data, dict):
        return data, [], []
    result = {}
    for k, v in data.items():
        path = f"{prefix}.{k}" if prefix else k
        if path in masked:
            result[k] = "***"
            hidden.append(path)
            continue
        covered = not allowed or any(path == a or path.startswith(a + ".") for a in allowed)
        partial = any(a.startswith(path + ".") for a in allowed)
        if not covered and not (partial and isinstance(v, dict | list)):
            dropped.append(path)
            continue
        result[k], d, h = filter_fields(v, allowed, masked, path)
        dropped += d
        hidden += h
    return result, sorted(set(dropped)), sorted(set(hidden))


def try_json(text: str):
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict | list) else None
