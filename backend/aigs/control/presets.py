"""厂商预置规则。除"工具描述变化即暂停"外，全部从观察模式开始（设计 PRD §7：先观察，后阻断）。"""
from ..policy.models import Rule

BUILTIN = [
    Rule(id="c0.unregistered-server", name="未登记的 MCP 服务", checkpoint="C0", kind="builtin", severity="high",
         description="调用的服务没有登记。网关没有它的地址，任何模式都无法转发，区别只在告警"),
    Rule(id="c0.unreviewed-server", name="未审核的 MCP 服务", checkpoint="C0", kind="builtin", severity="medium",
         description="服务已登记但还没审核通过"),
    Rule(id="c0.tool-changed", name="工具未登记或描述被改动", checkpoint="C0", kind="builtin", mode="block", severity="high",
         description="工具指纹与登记时不一致，暂停该工具并转待复审"),
    Rule(id="c0.unknown-source", name="令牌在未登记的来源使用", checkpoint="C0", kind="builtin", mode="alert", severity="high",
         description="应用 key 或 Agent 令牌从登记网段之外发来，可能已经泄露。没有登记网段的应用和 Agent 不检查"),
    Rule(id="c2.default-deny", name="工具调用默认拒绝", checkpoint="C2", kind="builtin", severity="medium",
         description="没有授权规则覆盖的调用"),
    Rule(id="c2.shadow-agent", name="影子 Agent", checkpoint="C2", kind="builtin", severity="medium",
         description="请求里没有可识别的身份，或 Agent 没有登记"),
]
CONTENT = [
    Rule(id="c1.injection", name="输入：注入与越狱", checkpoint="C1", kind="content", categories=["injection", "jailbreak"], action="deny", severity="high"),
    Rule(id="c1.privilege-claim", name="输入：自称管理员索取权限", checkpoint="C1", kind="content", categories=["privilege_claim"], action="log", severity="low"),
    Rule(id="c1.sensitive", name="输入：敏感数据脱敏", checkpoint="C1", kind="content", categories=["pii", "secret"], action="redact"),
    Rule(id="c3.injection", name="工具返回：间接注入剥离", checkpoint="C3", kind="content", severity="high",
         categories=["injection", "jailbreak", "indirect_injection", "hidden_text", "malicious_link"], action="strip"),
    Rule(id="c4.secret", name="输出：密钥外泄", checkpoint="C4", kind="content", categories=["secret"], action="deny", severity="high"),
    Rule(id="c4.pii-outside", name="输出：对外个人信息脱敏", checkpoint="C4", kind="content", categories=["pii"], action="redact",
         scope={"destinations": ["customer", "external_mail", "saas"]}),
]
