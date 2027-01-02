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


def _secret(name: str, suffix: str = "") -> str:
    """密钥类配置可以放在文件里：变量名中间加 _FILE，值是路径。"""
    if path := os.environ.get(f"{name}_FILE{suffix}", ""):
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    return os.environ.get(f"{name}{suffix}", "")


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
    # 沙箱服务的地址。不填就在控制面里用子进程跑，只适合试用
    sandbox_url: str = field(default_factory=lambda: os.environ.get("AIGS_SANDBOX_URL", ""))
    sandbox_token: str = field(default_factory=lambda: _secret("AIGS_SANDBOX_TOKEN"), repr=False)
    data_dir: str = field(default_factory=lambda: os.environ.get("AIGS_DATA_DIR", "./data"))
    db_url: str = field(default_factory=lambda: os.environ.get("AIGS_DB_URL", ""))

    # 身份：客户 IdP。多个签发方用逗号分隔，与 JWKS 地址按位置对应
    idp_issuers: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_ISSUERS", ""))
    idp_jwks_urls: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_JWKS_URLS", ""))
    idp_audience: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_AUDIENCE", "aigs"))
    # 哪些签发方给的控制台角色算数，逗号分隔。不填只认第一个
    console_issuers: str = field(default_factory=lambda: os.environ.get("AIGS_CONSOLE_ISSUERS", ""))
    # 控制台统一登录（OIDC 授权码加 PKCE）。client_id 和 console_url 都配置了才启用；签发方用上面的第一个
    oidc_client_id: str = field(default_factory=lambda: os.environ.get("AIGS_OIDC_CLIENT_ID", ""))
    oidc_client_secret: str = field(default_factory=lambda: _secret("AIGS_OIDC_CLIENT_SECRET"), repr=False)
    oidc_scopes: str = field(default_factory=lambda: os.environ.get("AIGS_OIDC_SCOPES", "openid profile email"))
    # 默认是签发方地址加 /.well-known/openid-configuration
    oidc_discovery_url: str = field(default_factory=lambda: os.environ.get("AIGS_OIDC_DISCOVERY_URL", ""))
    # 启用统一登录后，还允许粘贴令牌登录。只在身份系统出故障、要应急时打开
    token_login: bool = field(default_factory=lambda: os.environ.get("AIGS_TOKEN_LOGIN", "").lower() == "true")
    session_hours: float = field(default_factory=lambda: float(os.environ.get("AIGS_SESSION_HOURS", "8")))
    session_idle_minutes: float = field(default_factory=lambda: float(os.environ.get("AIGS_SESSION_IDLE_MINUTES", "30")))
    # 每个签发方是哪种身份系统：entra、keycloak、okta、generic。不写就按地址判断
    idp_kinds: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_KINDS", ""))
    # 员工编号用哪个字段。不写时 Entra ID 用 oid，其余用 sub
    idp_user_claims: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_USER_CLAIMS", ""))
    # 客户的角色或组名和我们的对应关系，JSON，例如 {"安全管理员组": "secadmin"}
    role_map: str = field(default_factory=lambda: os.environ.get("AIGS_ROLE_MAP", ""))
    roles_claim: str = field(default_factory=lambda: os.environ.get("AIGS_ROLES_CLAIM", "roles"))

    # 平台令牌服务。后端用 issuer 和 MCP 网关的 /sts/jwks 校验子令牌
    sts_issuer: str = field(default_factory=lambda: os.environ.get("AIGS_STS_ISSUER", "https://aigs.internal/sts"))
    sts_ttl_seconds: int = field(default_factory=lambda: int(os.environ.get("AIGS_STS_TTL_SECONDS", "120")))
    # 签名密钥多少天换一把
    sts_rotate_days: int = field(default_factory=lambda: max(int(os.environ.get("AIGS_STS_ROTATE_DAYS", "30")), 2))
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

    # 控制台用什么登录：oidc（默认）、feishu、lark、dingtalk、wecom。后四种见 control/imlogin.py
    login_kind: str = field(default_factory=lambda: os.environ.get("AIGS_LOGIN_KIND", "") or "oidc")
    # 企业编号：飞书的 tenant_key、钉钉和企业微信的 CorpId。只认这一家企业的人
    login_corp: str = field(default_factory=lambda: os.environ.get("AIGS_LOGIN_CORP", ""))
    login_agent: str = field(default_factory=lambda: os.environ.get("AIGS_LOGIN_AGENT", ""))
    # 拿哪个字段当员工编号，要和网关收到的员工令牌里的 sub 一致，否则“本人确认”对不上人
    login_user_field: str = field(default_factory=lambda: os.environ.get("AIGS_LOGIN_USER_FIELD", ""))
    # 第一批管理员，JSON：员工编号 → 角色
    login_roles: str = field(default_factory=lambda: os.environ.get("AIGS_LOGIN_ROLES", ""))

    # 读过外部内容之后多少分钟内，外发和高风险操作要多一道确认
    taint_minutes: int = field(default_factory=lambda: int(os.environ.get("AIGS_TAINT_MINUTES", "30")))

    # 入口校验过客户端证书，并把证书（转义过的 PEM）放在 X-AIGS-Client-Cert 里。入口没有这样配时不要打开，否则谁都能伪造这个头
    trust_client_cert: bool = field(default_factory=lambda: os.environ.get("AIGS_TRUST_CLIENT_CERT", "").lower() == "true")
    # 事件推到客户的 SOAR 或工单系统（OCSF 格式），带签名
    ticket_url: str = field(default_factory=lambda: os.environ.get("AIGS_TICKET_URL", ""))
    ticket_secret: str = field(default_factory=lambda: _secret("AIGS_TICKET_SECRET"), repr=False)

    own_client: bool = False
    # 哪个租户。主租户是集团自己
    tenant: str = "main"
    # 令牌里写着员工属于哪个租户的字段，可以是一个或多个
    # 服务商账号（身份系统里角色是 vendor）要用多因素认证登录。看令牌里的哪个字段，off 表示不检查
    vendor_mfa: str = field(default_factory=lambda: os.environ.get("AIGS_VENDOR_MFA", "amr=mfa|otp|hwk|fido"))
    tenant_claim: str = field(default_factory=lambda: os.environ.get("AIGS_TENANT_CLAIM", "aigs_tenant"))
    # Prometheus 抓取 /metrics 时用的令牌，不配置就不开放
    metrics_token: str = field(default_factory=lambda: os.environ.get("AIGS_METRICS_TOKEN", ""))

    def for_tenant(self, tenant: str) -> "Settings":
        """另一个租户的配置。密钥按租户推算；只属于某个租户的配置要单独设，不会沿用主租户的。"""
        if tenant == self.tenant:
            return self
        name = tenant.upper().replace("-", "_")
        own = lambda key: os.environ.get(f"{key}_{name}", "")  # noqa: E731
        # 租户有自己的登录客户端就用自己的；没有时和集团共用一个，前提是用同一个身份系统（见 login.py）
        client = {"oidc_client_id": own("AIGS_OIDC_CLIENT_ID"), "oidc_client_secret": _secret("AIGS_OIDC_CLIENT_SECRET", f"_{name}"), "oidc_discovery_url": own("AIGS_OIDC_DISCOVERY_URL"), "own_client": True} if own("AIGS_OIDC_CLIENT_ID") else {}
        im = {k: own(f"AIGS_{k.upper()}") for k in ("login_kind", "login_corp", "login_agent", "login_user_field", "login_roles")}
        if not client and not im["login_kind"] and self.login_kind != "oidc":
            client = {"oidc_client_id": "", "oidc_client_secret": ""}  # 集团的飞书、钉钉应用只认集团的人，子公司要配自己的
        if im["login_kind"] and not client:
            client = {"oidc_client_id": "", "oidc_client_secret": _secret("AIGS_OIDC_CLIENT_SECRET", f"_{name}"), "own_client": True}  # 企业微信没有 client_id
        im["login_kind"] = im["login_kind"] or "oidc"
        return replace(
            self, **client, **im, tenant=tenant, hash_key=tenant_key(self.hash_key, tenant), data_dir=os.path.join(self.data_dir, "tenants", tenant), control_url=f"{self.control_url.rstrip('/')}/t/{tenant}",
            sts_issuer=f"{self.sts_issuer.rstrip('/')}/t/{tenant}", console_url=f"{self.console_url}/t/{tenant}" if self.console_url else "", scim_token=own("AIGS_SCIM_TOKEN"), ticket_url=own("AIGS_TICKET_URL"), ticket_secret=_secret("AIGS_TICKET_SECRET", f"_{name}"),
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
