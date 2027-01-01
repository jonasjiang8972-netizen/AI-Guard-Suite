"""告警的风险判定和建议动作（架构 §20、FR-44）。四个因素各 0 到 2 分，相加后分低、中、高。"""

SUPPORTED_LANGS = {"zh", "ja", "en"}
LEVELS = ["low", "medium", "high"]
SUGGEST = {"low": "allow_log", "medium": "review", "high": "block"}
SUGGEST_TEXT = {"allow_log": "放行并记录", "review": "人工研判", "block": "拦截"}
# 同类建议被改成同一种处理达到这个次数，就提示写进策略
REPEAT = 3


def _system(level: str) -> tuple[int, str]:
    """目标系统敏感等级。资源域登记（FR-38）做好之前，用资产上填的数据级别代替。"""
    n = {"L1": 0, "L2": 0, "L3": 1, "L4": 2, "L5": 2}.get(level.upper().strip())
    return (1, "未登记数据级别，按重要处理") if n is None else (n, ["一般系统", "重要系统", "核心系统"][n])


def _data(e: dict) -> tuple[int, str]:
    cats = {c.split(".")[0] for h in e.get("hits") or [] for c in h.get("categories", [])}
    if "secret" in cats:
        return 2, "携带密钥或凭据"
    if "internal" in cats:
        return 2, "携带内部信息"
    return (1, "携带个人信息") if cats & {"pii", "field"} else (0, "没有识别出敏感数据")


def _ability(e: dict, tool: dict | None) -> tuple[int, str]:
    if tool and tool.get("outbound"):
        return 2, "工具能把内容发到外部"
    if tool and tool.get("high_risk"):
        return 2, "工具能写入或执行"
    if e.get("tool") and not tool:
        return 1, "工具没有登记，能力未知"
    return (0, "只读工具") if e.get("tool") else (0, "没有调用工具")


def _who(e: dict) -> tuple[int, str]:
    path = e.get("identity_path")
    if path == "shadow" or e.get("rule_id") == "c2.shadow-agent":
        return 2, "发起方身份不明"
    if e.get("destination") == "customer" or (e.get("app_template") == "external"):
        return 1, "外部用户发起"
    return (1, "Agent 自主发起") if path == "nhi" else (0, "员工发起")


UNVETTED = {
    "c0.unregistered-server": "服务没有登记", "c0.unreviewed-server": "服务还没审核", "c0.tool-changed": "工具没有登记，或描述与登记时不一致", "c2.shadow-agent": "Agent 没有登记",
}
ATTACK = {"injection", "jailbreak", "indirect_injection", "hidden_text", "malicious_link", "tool_poisoning"}


def assess(e: dict, server: dict | None, app: dict | None) -> dict:
    tool = next((t for t in (server or {}).get("tools", []) if t["name"] == e.get("tool")), None)
    e = {**e, "app_template": (app or {}).get("template")}
    parts = {
        "system": _system((server or app or {}).get("data_level") or ""), "data": _data(e), "ability": _ability(e, tool), "who": _who(e),
    }
    score = sum(v for v, _ in parts.values())
    level = 0 if score <= 2 else 1 if score <= 4 else 2
    reasons = [t for v, t in sorted(parts.values(), key=lambda p: -p[0]) if v]
    cats = {c.split(".")[0] for h in e.get("hits") or [] for c in h.get("categories", [])}
    # 四个因素只看"碰了什么"，看不出"是不是攻击"、"有没有人审过"。这几种情况至少要人工看一眼，不能建议直接放行
    alarm = "命中攻击特征" if cats & ATTACK else UNVETTED.get(e.get("rule_id") or "", "")
    if alarm:
        level = max(level, 1)
        reasons.insert(0, alarm)
    unknown = [x for x in e.get("languages") or [] if x not in SUPPORTED_LANGS]
    if unknown:
        level = min(level + 1, 2)
        reasons.insert(0, "含检测不可靠的语言")
    risk = LEVELS[level]
    covered = e.get("mode") == "block" and bool(e.get("rule_id"))
    return {
        "risk": risk, "suggestion": SUGGEST[risk], "reason": "，".join(reasons[:3]) or "四个因素都在最低档",
        "factors": {k: {"score": v, "text": t} for k, (v, t) in parts.items()}, "covered_by": e.get("rule_name") if covered else "",
        "signature": "-".join(str(v) for v, _ in parts.values()) + f"|{e.get('rule_id') or ''}",
    }
