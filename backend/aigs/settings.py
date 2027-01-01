"""运行配置。全部来自环境变量；密钥类配置没有默认值，缺失时拒绝启动。"""
import os
from dataclasses import dataclass, field


def _need(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"缺少环境变量 {name}，请参照 backend/.env.example 配置")
    return value


@dataclass(frozen=True)
class Settings:
    # 数据面与控制面之间的共享令牌
    service_token: str = field(default_factory=lambda: _need("AIGS_SERVICE_TOKEN"))
    # 原文哈希和审计链使用的密钥。用 HMAC 而不是裸 SHA-256：证件号、手机号取值空间小，裸哈希可以被穷举还原
    hash_key: str = field(default_factory=lambda: _need("AIGS_HASH_KEY"))
    control_url: str = field(default_factory=lambda: os.environ.get("AIGS_CONTROL_URL", "http://127.0.0.1:8080"))
    detection_url: str = field(default_factory=lambda: os.environ.get("AIGS_DETECTION_URL", "http://127.0.0.1:8083"))
    data_dir: str = field(default_factory=lambda: os.environ.get("AIGS_DATA_DIR", "./data"))
    db_url: str = field(default_factory=lambda: os.environ.get("AIGS_DB_URL", ""))

    # 身份：客户 IdP。多个签发方用逗号分隔，与 JWKS 地址按位置对应
    idp_issuers: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_ISSUERS", ""))
    idp_jwks_urls: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_JWKS_URLS", ""))
    idp_audience: str = field(default_factory=lambda: os.environ.get("AIGS_IDP_AUDIENCE", "aigs"))
    roles_claim: str = field(default_factory=lambda: os.environ.get("AIGS_ROLES_CLAIM", "roles"))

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
    console_dir: str = field(default_factory=lambda: os.environ.get("AIGS_CONSOLE_DIR", ""))
    # 仅演示用：控制台显示演示账号登录入口。生产环境不要设置
    demo_idp_url: str = field(default_factory=lambda: os.environ.get("AIGS_DEMO_IDP_URL", ""))
