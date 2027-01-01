"""策略、资产的数据模型。一期不用策略描述语言（FR-48 分期），规则就是下面这些结构化字段。"""
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

Mode = Literal["observe", "alert", "block"]
Checkpoint = Literal["C0", "C1", "C2", "C3", "C4"]


class Scope(BaseModel):
    """空列表表示不限。工具用"server 标识/工具名"定位，避免不同 server 的工具重名（架构 §12）。"""

    apps: list[str] = []
    agents: list[str] = []
    servers: list[str] = []
    tools: list[str] = []
    user_roles: list[str] = []
    destinations: list[str] = []


class ModeOverride(Scope):
    mode: Mode


Op = Literal[
    "equals_claim", "in", "not_in", "matches", "max", "min", "domain_in", "domain_not_in",
    "path_within", "sql_readonly", "exists",
]


class Condition(BaseModel):
    arg: str
    op: Op
    value: Any = None


class Rule(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._\-]{1,63}$")
    name: str = Field(min_length=1, max_length=80)
    description: str = ""
    checkpoint: Checkpoint
    kind: Literal["content", "tool_grant", "field_filter", "builtin"]
    scope: Scope = Scope()
    mode: Mode = "observe"
    overrides: list[ModeOverride] = []
    enabled: bool = True
    severity: Literal["low", "medium", "high"] = "medium"
    # content：命中哪些类别、怎么处置
    categories: list[str] = []
    keywords: list[str] = []
    min_score: float = 0.7
    action: Literal["log", "redact", "strip", "drop", "deny"] = "log"
    # tool_grant：授权条件。没有任何授权命中的调用按默认拒绝处理
    allow_autonomous: bool = False
    allow_if: list[Condition] = []
    confirm_if: list[Condition] = []
    always_confirm: bool = False
    # field_filter：返回字段白名单和需要打码的字段
    allowed_fields: list[str] = []
    mask_fields: list[str] = []
    version: int = 0

    @model_validator(mode="after")
    def _check(self):
        want = {"content": {"C1", "C3", "C4"}, "tool_grant": {"C2"}, "field_filter": {"C3"}, "builtin": {"C0", "C2"}}
        if self.checkpoint not in want[self.kind]:
            raise ValueError(f"{self.kind} 类规则不能用在 {self.checkpoint}")
        if self.kind == "content" and not (self.categories or self.keywords):
            raise ValueError("内容规则至少要选一个类别或填一个关键词")
        if self.action == "strip" and self.checkpoint != "C3":
            raise ValueError("剥离只用于工具返回内容（C3）")
        if self.kind == "field_filter" and not (self.allowed_fields or self.mask_fields):
            raise ValueError("字段规则至少要填一个字段")
        if self.kind in ("tool_grant", "field_filter") and not (self.scope.tools or self.scope.servers):
            raise ValueError("必须指定 MCP 服务或工具")
        import re
        for c in self.allow_if + self.confirm_if:
            if c.op == "matches":
                try:
                    re.compile(str(c.value))
                except re.error as e:
                    raise ValueError(f"参数 {c.arg} 的正则不正确：{e}") from e
            if c.op in ("in", "not_in", "domain_in", "domain_not_in", "path_within") and not isinstance(c.value, list):
                raise ValueError(f"参数 {c.arg} 的 {c.op} 条件要填列表")
            if c.op in ("max", "min") and not isinstance(c.value, int | float):
                raise ValueError(f"参数 {c.arg} 的 {c.op} 条件要填数字")
        return self


class App(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,63}$")
    name: str
    owner: str = ""
    data_level: str = ""
    template: Literal["external", "internal", "dev", "saas"] = "internal"
    destination: Literal["employee", "customer", "external_mail", "saas"] = "employee"
    model: str = ""
    upstream_base_url: str = ""
    credential_ref: str = ""
    on_failure: Literal["open", "closed"] = "open"
    block_message: str = "抱歉，这个请求暂时无法处理。如有疑问请联系客服。"
    key_hash: str = ""
    status: Literal["active", "suspended"] = "active"


class Agent(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,63}$")
    name: str
    app_id: str = ""
    owner: str = ""
    purpose: str = ""
    client_id: str
    allowed_servers: list[str] = []
    status: Literal["active", "suspended"] = "active"


class Tool(BaseModel):
    name: str
    description: str = ""
    input_schema: dict = {}
    fingerprint: str = ""
    status: Literal["approved", "pending", "blocked"] = "pending"
    high_risk: bool = False
    # 会把内容送出去的工具（邮件、上传）：参数按 C4 出站规则检测
    outbound: bool = False
    destination: str = "external_mail"
    on_failure: Literal["open", "closed"] = "open"


class Server(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]{0,63}$")
    name: str
    owner: str = ""
    upstream_url: str
    credential_ref: str = ""
    data_level: str = ""
    external: bool = False
    # 返回网页、邮件、文档等外部内容的服务要查间接注入
    untrusted_content: bool = False
    # 每隔多少秒重新核对一次工具指纹；0 表示每次调用前都核对（FR-03、FR-22 的验收口径）
    verify_interval_s: int = 0
    status: Literal["approved", "pending", "blocked"] = "pending"
    tools: list[Tool] = []


class Bundle(BaseModel):
    """控制面下发给数据面的完整策略快照。"""

    revision: int = 0
    generated_at: str = ""
    apps: list[App] = []
    agents: list[Agent] = []
    servers: list[Server] = []
    rules: list[Rule] = []
    # 影子运行中的候选版本：只记录，不生效
    shadow: list[Rule] = []
