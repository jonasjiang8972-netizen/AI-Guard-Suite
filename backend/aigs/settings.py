"""运行配置。全部来自环境变量；密钥类配置没有默认值，缺失时拒绝启动。"""
import hashlib
import hmac
import os
from dataclasses import dataclass, field, replace


def _need(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"缺少环境变量 {name}，请参照 deploy/.env.example 配置")
    return value


@dataclass(frozen=True)
class Settings:
    # 数据面与控制面之间的共享令牌
    service_token: str = field(default_factory=lambda: _need("AIGS_SERVICE_TOKEN"))
    # 原文哈希和审计链使用的密钥。用 HMAC 而不是裸 SHA-256：证件号、手机号取值空间小，裸哈希可以被穷举还原
    hash_key: str = field(default_factory=lambda: _need("AIGS_HASH_KEY"))
    # 检测引擎单独用一个令牌，这样检测容器里不用放上面那个：拿到服务令牌就能登记签名公钥、写审计
    detection_token: str = ""
    control_url: str = field(default_factory=lambda: os.environ.get("AIGS_CONTROL_URL", "http://127.0.0.1:8080"))
    detection_url: str = field(default_factory=lambda: os.environ.get("AIGS_DETECTION_URL", "http://127.0.0.1:8083"))
    data_dir: str = field(default_factory=lambda: os.environ.get("AIGS_DATA_DIR", "./data"))
    db_url: str = field(default_factory=lambda: os.environ.get("AIGS_DB_URL", ""))

    # 身份：客户 IdP。多个签发方用逗号分隔，与 JWKS 地址按位置对应
    idp_issuers: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_ISSUERS", ""))
    idp_jwks_urls: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_JWKS_URLS", ""))
    idp_audience: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_AUDIENCE", "aigs"))
    # 哪些签发方给的控制台角色算数，逗号分隔。不填只认第一个
    console_issuers: str = field(default_factory=lambda: os.environ.get("AIGS_CONSOLE_ISSUERS", ""))
    roles_claim: str = field(default_factory=lambda: os.environ.get("AIGS_ROLES_CLAIM", "roles"))

    # 平台令牌服务。后端用 issuer 和 MCP 网关的 /sts/jwks 校验子令牌
    sts_issuer: str = field(default_factory=lambda: os.environ.get("AIGS_STS_ISSUER", "https://aigs.internal/sts"))
    sts_ttl_seconds: int = field(default_factory=lambda: int(os.environ.get("AIGS_STS_TTL_SECONDS", "120")))
    # 身份系统推送员工状态（SCIM）时用的令牌，留空则不开放这个接口
    scim_token: str = field(default_factory=lambda: os.environ.get("AIGS_SCIM_TOKEN", ""))
    # 多少天没有调用算孤儿身份
    orphan_days: int = field(default_factory=lambda: int(os.environ.get("AIGS_ORPHAN_DAYS", "90")))

    policy_poll_seconds: float = field(default_factory=lambda: float(os.environ.get("AIGS_POLICY_POLL_SECONDS", "3")))
    detect_timeout_ms: int = field(default_factory=lambda: int(os.environ.get("AIGS_DETECT_TIMEOUT_MS", "300")))
    breaker_failures: int = field(default_factory=lambda: int(os.environ.get("AIGS_BREAKER_FAILURES", "5")))
    breaker_open_seconds: float = field(default_factory=lambda: float(os.environ.get("AIGS_BREAKER_OPEN_SECONDS", "60")))
    stream_window: int = field(default_factory=lambda: int(os.environ.get("AIGS_STREAM_WINDOW", "50")))
    stream_overlap: int = field(default_factory=lambda: int(os.environ.get("AIGS_STREAM_OVERLAP", "20")))
    location: str = field(default_factory=lambda: os.environ.get("AIGS_LOCATION", ""))
    allowed_origins: str = field(default_factory=lambda: os.environ.get("AIGS_ALLOWED_ORIGINS", ""))

    # SIEM：syslog://host:514、syslog+tcp://host:514 或 http(s)://...，留空则不转发
    siem_url: str = field(default_factory=lambda: os.environ.get("AIGS_SIEM_URL", ""))
    siem_token_env: str = field(default_factory=lambda: os.environ.get("AIGS_SIEM_TOKEN_ENV", ""))
    # 保存原文时加密用的密钥，是凭据引用（vault:… 或 env:变量名）。网关和控制面都要配置，不配置就不能开启保存原文
    original_key_ref: str = field(default_factory=lambda: os.environ.get("AIGS_ORIGINAL_KEY_REF", ""))
    # 邮件：客户的 SMTP 中继。密码是凭据引用（env:变量名 或 vault:…），不直接写在这里
    smtp_host: str = field(default_factory=lambda: os.environ.get("AIGS_SMTP_HOST", ""))
    smtp_port: int = field(default_factory=lambda: int(os.environ.get("AIGS_SMTP_PORT", "587")))
    smtp_security: str = field(default_factory=lambda: os.environ.get("AIGS_SMTP_SECURITY", "starttls"))  # starttls、ssl 或 none
    smtp_user: str = field(default_factory=lambda: os.environ.get("AIGS_SMTP_USER", ""))
    smtp_password_ref: str = field(default_factory=lambda: os.environ.get("AIGS_SMTP_PASSWORD_REF", ""))
    smtp_from: str = field(default_factory=lambda: os.environ.get("AIGS_SMTP_FROM", ""))
    # 控制台对外的地址，用在 IM 卡片和邮件的链接里
    console_url: str = field(default_factory=lambda: os.environ.get("AIGS_CONSOLE_URL", "").rstrip("/"))

    console_dir: str = field(default_factory=lambda: os.environ.get("AIGS_CONSOLE_DIR", ""))
    # 仅演示用：控制台显示演示账号登录入口。生产环境不要设置
    demo_idp_url: str = field(default_factory=lambda: os.environ.get("AIGS_DEMO_IDP_URL", ""))

    # 哪个租户。主租户是集团自己
    tenant: str = "main"
    # 令牌里写着员工属于哪个租户的字段，可以是一个或多个
    tenant_claim: str = field(default_factory=lambda: os.environ.get("AIGS_TENANT_CLAIM", "aigs_tenant"))
    # Prometheus 抓取 /metrics 时用的令牌，不配置就不开放
    metrics_token: str = field(default_factory=lambda: os.environ.get("AIGS_METRICS_TOKEN", ""))

    def for_tenant(self, tenant: str) -> "Settings":
        """另一个租户的配置。密钥按租户推算；只属于某个租户的配置要单独设，不会沿用主租户的。"""
        if tenant == self.tenant:
            return self
        name = tenant.upper().replace("-", "_")
        own = lambda key: os.environ.get(f"{key}_{name}", "")  # noqa: E731
        return replace(
            self, tenant=tenant, hash_key=tenant_key(self.hash_key, tenant), data_dir=os.path.join(self.data_dir, "tenants", tenant), control_url=f"{self.control_url.rstrip('/')}/t/{tenant}",
            sts_issuer=f"{self.sts_issuer.rstrip('/')}/t/{tenant}", console_url=f"{self.console_url}/t/{tenant}" if self.console_url else "", scim_token=own("AIGS_SCIM_TOKEN"),
            original_key_ref=own("AIGS_ORIGINAL_KEY_REF"), siem_url=own("AIGS_SIEM_URL") or self.siem_url, siem_token_env=f"AIGS_SIEM_TOKEN_{name}" if own("AIGS_SIEM_URL") else self.siem_token_env)

    def __post_init__(self):
        if not self.detection_token:
            object.__setattr__(self, "detection_token", detection_token(self.service_token))


def tenant_key(hash_key: str, tenant: str) -> str:
    """每个租户的哈希和审计链密钥都不同，拿到一个推不出另一个。"""
    return hash_key if tenant == "main" else hmac.new(hash_key.encode(), f"tenant|{tenant}".encode(), hashlib.sha256).hexdigest()


def detection_token(service_token: str) -> str:
    """没单独配置时，从服务令牌单向推算出来。"""
    return os.environ.get("AIGS_DETECTION_TOKEN", "") or hmac.new(service_token.encode(), b"aigs-detection", hashlib.sha256).hexdigest()
