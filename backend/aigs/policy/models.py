"""策略、资产的数据模型。一期不用策略描述语言（FR-48 分期），规则就是下面这些结构化字段。"""
import ipaddress
import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

Mode = Literal["observe", "alert", "block"]
Checkpoint = Literal["C0", "C1", "C2", "C3", "C4"]


def check_sources(v: list[str]) -> list[str]:
    out = []
    for x in v:
        try:
            out.append(str(ipaddress.ip_network(x.strip(), strict=False)))
        except ValueError as e:
            raise ValueError(f"来源 {x} 不是正确的 IP 或网段") from e
    return out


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
    # 除了处置，命中后另外产生一条告警。脱敏后照常放行的请求，平时不告警
    alert: bool = False
    # 类别里选了外部链接（external_link）时，这些域名和它们的子域名放行
    allowed_domains: list[str] = []
    action: Literal["log", "redact", "strip", "drop", "deny"] = "log"
    # tool_grant：授权条件。没有任何授权命中的调用按默认拒绝处理
    allow_autonomous: bool = False
    allow_if: list[Condition] = []
    confirm_if: list[Condition] = []
    always_confirm: bool = False
    # field_filter：返回字段白名单和需要打码的字段
    allowed_fields: list[str] = []
    mask_fields: list[str] = []
    # 调用异常类内置规则的门槛，0 表示用默认值，见 policy/tasks.py
    limit: int = Field(0, ge=0, le=100_000)
    version: int = 0

    @field_validator("allowed_domains")
    @classmethod
    def _domains(cls, v):
        out = []
        for x in v:
            d = x.strip().lower().rstrip(".").removeprefix("*.")
            if not re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9])?\.)+[a-z0-9\-]{2,63}", d):
                raise ValueError(f"{x} 不是域名。只写域名，不带 https:// 和路径")
            out.append(d)
        return list(dict.fromkeys(out))

    @model_validator(mode="after")
    def _check(self):
        want = {"content": {"C1", "C3", "C4"}, "tool_grant": {"C2"}, "field_filter": {"C3"}, "builtin": {"C0", "C1", "C2", "C4"}}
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
    require_user_token: bool = False  # 每次调用都必须带员工令牌
    credential_ref: str = ""
    on_failure: Literal["open", "closed"] = "open"
    block_message: str = "抱歉，这个请求暂时无法处理。如有疑问请联系客服。"
    key_hash: str = ""
    # 允许使用这个应用 key 的来源网段；不填表示不限。从别处来的调用按"来源异常"处理（FR-20）
    allowed_sources: list[str] = []
    # 命中规则时保存加密的原文，单位天；0 表示不存（默认）
    keep_original_days: int = Field(0, ge=0, le=90)
    domain_id: str = ""
    status: Literal["active", "suspended"] = "active"

    _sources = field_validator("allowed_sources")(check_sources)


class Agent(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,63}$")
    name: str
    app_id: str = ""
    owner: str = ""
    purpose: str = ""
    client_id: str
    allowed_servers: list[str] = []
    data_level: str = ""
    # 这个 Agent 访问某个服务时用自己的凭据引用，不填就用服务上登记的那一份
    credentials: dict[str, str] = {}
    allowed_sources: list[str] = []
    # 一次任务最多调用多少次工具，超过就暂停（FR-08）。0 表示用规则里的统一上限
    max_calls: int = Field(0, ge=0, le=100_000)
    # retired：已下线。名下令牌作废，凭据进入待回收（FR-54）
    status: Literal["active", "suspended", "retired"] = "active"
    domain_id: str = ""  # 不填就跟着所属应用
    partner_id: str = ""  # 外部方的 Agent

    _sources = field_validator("allowed_sources")(check_sources)


class Tool(BaseModel):
    name: str
    description: str = ""
    input_schema: dict = {}
    fingerprint: str = ""
    fp_version: int = 1  # 指纹算法的版本，见 policy/fingerprint.py
    title: str = ""
    annotations: dict = {}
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
    # 网关怎么把凭据交给后端：Bearer、Basic（值写成 用户名:密码），或放进指定的请求头
    credential_style: Literal["bearer", "basic", "header"] = "bearer"
    credential_header: str = Field("X-API-Key", pattern=r"^[A-Za-z][A-Za-z0-9\-]{0,63}$")
    # 接入三档（架构 §11）：只观察；共享账号加标注；完整令牌交换
    token_tier: Literal["observe", "annotated", "exchange"] = "annotated"
    # 子令牌的受众，不填就用服务地址
    audience: str = ""
    data_level: str = ""
    domain_id: str = ""
    external: bool = False
    # 读资源、取提示词模板这类不经过工具的请求，检测不可用时放行还是拒绝
    on_failure: Literal["open", "closed"] = "open"
    # 返回网页、邮件、文档等外部内容的服务要查间接注入
    untrusted_content: bool = False
    # 每隔多少秒重新核对一次工具指纹；0 表示每次调用前都核对（FR-03、FR-22 的验收口径）
    verify_interval_s: int = 0
    status: Literal["approved", "pending", "blocked"] = "pending"
    tools: list[Tool] = []


class Connector(BaseModel):
    """凭据产品的连接器。自己的登录凭据也只写环境变量名。"""

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]{0,31}$")
    kind: Literal["vault"] = "vault"
    name: str = ""
    address: str = Field(pattern=r"^https?://[^\s]+$")
    auth: Literal["approle", "token"] = "approle"
    # 只能用 AIGS_VAULT_ 开头的变量，避免把平台的其他密钥发给填错的地址
    role_id_env: str = Field("AIGS_VAULT_ROLE_ID", pattern=r"^AIGS_VAULT_[A-Z0-9_]{1,64}$")
    secret_id_env: str = Field("AIGS_VAULT_SECRET_ID", pattern=r"^AIGS_VAULT_[A-Z0-9_]{1,64}$")
    token_env: str = Field("AIGS_VAULT_TOKEN", pattern=r"^AIGS_VAULT_[A-Z0-9_]{1,64}$")
    prefix: str = ""
    # 以下是高级参数，都有默认值
    mount: str = "secret"
    namespace: str = ""
    timeout_ms: int = Field(2000, ge=100, le=10_000)
    cache_seconds: int = Field(0, ge=0, le=300)


class Revocation(BaseModel):
    """吊销记录：这个时间点之前签发的令牌一律不认。"""

    kind: Literal["user", "agent"]
    id: str
    since: int


class Rollout(BaseModel):
    """上线走到哪一步（FR-35）。只观察时，任何规则都不拦；试点和扩大时，只对名单里的应用拦；开启拦截后按规则自己的模式。"""

    stage: Literal["observe", "pilot", "expand", "enforce"] = "enforce"
    apps: list[str] = []


class Exemption(BaseModel):
    """误拦申诉批下来的临时放行：某条内容规则，对某个应用里的某个人，在到期之前只记录不拦。"""

    id: str
    rule_id: str
    app_id: str
    user_id: str = ""
    until: str


class Partner(BaseModel):
    """外部方：子公司、合作伙伴、供应链（FR-21）。它的 Agent 各有自己的客户端身份，权限以合同为准。"""

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]{0,31}$")
    name: str = Field(min_length=1, max_length=80)
    contact: str = Field("", max_length=200)
    contract: str = Field("", max_length=80)
    starts_on: str = Field("", pattern=r"^(\d{4}-\d{2}-\d{2}|)$")
    expires_on: str = Field("", pattern=r"^(\d{4}-\d{2}-\d{2}|)$")
    # 合同范围内的工具，写 服务编号/工具名；整个服务写 服务编号/*
    tools: list[str] = Field([], max_length=200)
    allowed_sources: list[str] = []
    # 客户端证书的 SHA-256 指纹，由入口校验证书后带过来。填了就必须对上
    cert_sha256: list[str] = []
    per_minute: int = Field(60, ge=1, le=100_000)
    status: Literal["active", "ended"] = "active"

    _sources = field_validator("allowed_sources")(check_sources)

    @field_validator("cert_sha256")
    @classmethod
    def _certs(cls, v):
        out = [x.replace(":", "").strip().lower() for x in v]
        if any(not re.fullmatch("[0-9a-f]{64}", x) for x in out):
            raise ValueError("证书指纹要写 SHA-256，64 位十六进制")
        return out

    def covers(self, server: str, tool: str) -> bool:
        return f"{server}/{tool}" in self.tools or f"{server}/*" in self.tools


class Languages(BaseModel):
    """语言设置（FR-45）。没有语言包的语言只认得出、检测不了，按这里定的处理。"""

    off: list[str] = []  # 关掉的已支持语言：只留规则层
    actions: dict[str, Literal["pass", "block", "confirm"]] = {}
    default: Literal["pass", "block", "confirm"] = "pass"


class Bundle(BaseModel):
    partners: list[Partner] = []
    languages: Languages = Languages()
    files: dict | None = None
    # 被阻断的会话：链路编号 → 到什么时候
    blocked_tasks: dict[str, str] = {}
    tenant: dict | None = None
    """控制面下发给数据面的完整策略快照。"""

    revision: int = 0
    generated_at: str = ""
    apps: list[App] = []
    agents: list[Agent] = []
    servers: list[Server] = []
    rules: list[Rule] = []
    rollout: Rollout = Rollout()
    exemptions: list[Exemption] = []
    # 客户自己的识别项和流式窗口
    dlp: dict | None = None
    # 影子运行中的候选版本：只记录，不生效
    shadow: list[Rule] = []
    connectors: list[Connector] = []
    # 停用的凭据引用，网关不再取用
    blocked_refs: list[str] = []
    revocations: list[Revocation] = []
    # 身份系统里已禁用的员工，含各种标识（编号、登录名、邮箱），小写
    disabled_users: list[str] = []
    # 各网关和控制面的令牌服务公钥
    sts_keys: list[dict] = []
    # 共用的签名密钥，私钥是密文，只发给 MCP 网关
    signing: list[dict] = []
