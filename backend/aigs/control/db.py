import hashlib
import json
import math
import os
import ssl
import sys
import threading
import time
import uuid
from pathlib import Path

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Column,
    Float,
    Index,
    Integer,
    MetaData,
    Table,
    Text,
    TypeDecorator,
    UniqueConstraint,
    create_engine,
    delete,
    event,
    func,
    insert,
    select,
    text,
)
from sqlalchemy import String as _String
from sqlalchemy.engine import Connection, make_url

from ..common import keyed_hash, now_iso
from ..settings import Settings
from ..tenancy import MAIN

md = MetaData()


class Str(TypeDecorator):
    """文字列。长度只作说明，不强制：超长的在入口处截断或拒绝，不能到写库时才报错。

    PostgreSQL 上固定用 C 排序规则：时间存成 ISO 文字，按语言规则排序会忽略标点，先后就错了。它也存不了 NUL 字符，去掉。
    """
    impl = _String
    cache_ok = True

    def __init__(self, size: int = 0):
        super().__init__()
        self.size = size

    def load_dialect_impl(self, dialect):
        return dialect.type_descriptor(_String(collation="C") if dialect.name == "postgresql" else _String())

    def process_bind_param(self, value, dialect):
        return value.replace("\0", "") if isinstance(value, str) else value


String = Str
Serial = BigInteger().with_variant(Integer, "sqlite")


def _doc(name: str) -> Table:
    """资产类表：主键加 JSON 文档，字段定义以 policy/models.py 为准。"""
    return Table(name, md, Column("id", String(64), primary_key=True), Column("doc", JSON, nullable=False), Column("updated_at", String(32)))


apps, agents, servers = _doc("apps"), _doc("agents"), _doc("servers")

rules = Table(
    "rules", md, Column("id", String(64), primary_key=True), Column("active_version", Integer),
    Column("latest_version", Integer, nullable=False), Column("created_at", String(32)),
)
# 版本只增不改（FR-49）
rule_versions = Table(
    "rule_versions", md, Column("rule_id", String(64), primary_key=True), Column("version", Integer, primary_key=True),
    Column("doc", JSON, nullable=False), Column("source", String(32)), Column("previous", Integer), Column("author", String(128)),
    Column("author_name", String(128)), Column("reason", Text), Column("created_at", String(32)),
    Column("approved_by", String(128)), Column("activated_at", String(32)),
    # 走到哪一段：draft 草稿、tested 沙箱通过、shadow 影子运行、submitted 待审批、live 生效过、rejected 驳回、superseded 被新版本替代
    Column("stage", String(16)), Column("report_id", String(32)), Column("shadow_from", String(32)),
)
# 每条规则的打标时间线：生效、退回观察、回退、批量撤回各记一次（FR-50）
activations = Table(
    "activations", md, Column("n", Serial, primary_key=True, autoincrement=True), Column("rule_id", String(64), index=True), Column("version", Integer),
    Column("previous", Integer), Column("ts", String(32), index=True), Column("kind", String(16)), Column("actor", String(128)), Column("actor_name", String(128)),
    Column("reason", Text), Column("batch", String(32)),
)
samples = Table(
    "samples", md, Column("id", String(32), primary_key=True), Column("rule_id", String(64), index=True), Column("name", String(200)), Column("expect", String(16)),
    Column("input", JSON, nullable=False), Column("author_name", String(128)), Column("created_at", String(32)),
)
reports = Table(
    "reports", md, Column("id", String(32), primary_key=True), Column("rule_id", String(64), index=True), Column("version", Integer), Column("status", String(16)),
    Column("started_at", String(32)), Column("destroyed_at", String(32)), Column("actor_name", String(128)), Column("rerun_of", String(32)), Column("consistent", Boolean),
    Column("purpose", String(16)), Column("doc", JSON, nullable=False),
)
# 影子运行的结果单独存放，不进审计链
shadow_counts = Table(
    "shadow_counts", md, Column("id", String(64), primary_key=True), Column("rule_id", String(64), index=True), Column("version", Integer), Column("day", String(10)),
    Column("app_id", String(64)), *(Column(k, Integer) for k in ("evaluated", "hits", "stop", "confirm", "new_stop", "new_pass", "skipped")),
)
shadow_records = Table(
    "shadow_records", md, Column("id", String(64), primary_key=True), Column("rule_id", String(64), index=True), Column("version", Integer), Column("ts", String(32)),
    Column("trace_id", String(64)), Column("app_id", String(64)), Column("agent_id", String(128)), Column("tool", String(200)), Column("would", String(8)),
    Column("live", String(8)), Column("change", String(12)), Column("detail", Text),
)
changes = Table(
    "changes", md, Column("id", String(32), primary_key=True), Column("rule_id", String(64)), Column("version", Integer),
    Column("status", String(16)), Column("author", String(128)), Column("author_name", String(128)), Column("reason", Text),
    Column("created_at", String(32)), Column("decided_by", String(128)), Column("decided_name", String(128)),
    Column("decided_at", String(32)), Column("comment", Text),
    # 规则以外也要走流程审批的事：上线阶段、临时放行、服务商访问、DLP 配置。kind 为空是规则变更
    Column("kind", String(12)), Column("title", String(200)), Column("payload", JSON(none_as_null=True)),
)
# PostgreSQL 上审计表每段多少条（基准流量下约 5 天），迁移时定下来
PARTITION = int(os.environ.get("AIGS_EVENTS_PARTITION", "20000000"))
# 审计链每校验这么多条记一个位置
MARK = 200_000
events = Table(
    "events", md, Column("seq", Serial, primary_key=True, autoincrement=True), Column("id", String(64), nullable=False),
    Column("ts", String(32), index=True), Column("event_type", String(32)), Column("trace_id", String(64), index=True),
    Column("checkpoint", String(4)), Column("app_id", String(64)), Column("agent_id", String(128)), Column("user_id", String(128)),
    Column("server", String(64)), Column("tool", String(128)), Column("decision", String(16)), Column("effect", String(16)),
    Column("mode", String(8)), Column("rule_id", String(64)), Column("severity", String(8)), Column("latency_ms", Float),
    Column("payload", Text, nullable=False), Column("prev_hash", String(64)), Column("hash", String(64)),
)
# 审计页的每个筛选项都要有索引，否则查一个很少出现的值要扫完整张表：500 万条时超过 10 秒
for _col in ("event_type", "app_id", "agent_id", "user_id", "server", "tool", "rule_id"):
    Index(f"ix_events_{_col}_seq", events.c[_col], events.c.seq)
# 判定、结果和检查点里只有少见的值需要索引：常见的值很快就能凑满一页，全都建索引只会拖慢写入
RARE = {"effect": "effect <> 'passed'", "decision": "decision <> 'allow'", "checkpoint": "checkpoint = 'C0'"}
for _col, _when in RARE.items():
    Index(f"ix_events_{_col}_rare", events.c[_col], events.c.seq, postgresql_where=text(_when), sqlite_where=text(_when))
# 已经校验过的每一段：从哪到哪、首尾哈希、条数、什么时候校验的。带签名，改库的人伪造不了
chain_marks = Table(
    "chain_marks", md, Column("seq", BigInteger, primary_key=True, autoincrement=False), Column("start", BigInteger, nullable=False), Column("start_hash", String(64)), Column("hash", String(64)),
    Column("n", Integer), Column("checked_at", String(32)), Column("sig", String(64)),
)
# 总览和“员工与 Agent”页用的每日汇总，写审计时一起更新，不用每次打开页面都去数原始记录
event_daily = Table(
    "event_daily", md, *(Column(k, String(n), primary_key=True) for k, n in (("day", 10), ("checkpoint", 4), ("decision", 16), ("effect", 16), ("app_id", 64), ("agent_id", 128), ("server", 64))),
    Column("calls", Integer), Column("last_ts", String(32)),
)
user_daily = Table(
    "user_daily", md, Column("day", String(10), primary_key=True), Column("user_id", String(128), primary_key=True), Column("agent_id", String(128), primary_key=True),
    Column("user_name", String(128)), Column("calls", Integer), Column("last_ts", String(32)),
)
rule_hits = Table(
    "rule_hits", md, Column("n", Serial, primary_key=True, autoincrement=True), Column("event_id", String(64)),
    Column("rule_id", String(64), index=True), Column("ts", String(32), index=True), Column("mode", String(8)), Column("enforced", Boolean),
)
alerts = Table(
    "alerts", md, Column("id", String(32), primary_key=True), Column("key", String(400), index=True), Column("status", String(20), index=True),
    Column("severity", String(8)), Column("rule_id", String(64)), Column("rule_name", String(128)), Column("checkpoint", String(4)),
    Column("title", String(300)), Column("app_id", String(64)), Column("agent_id", String(128)), Column("user_name", String(128)),
    Column("server", String(64)), Column("tool", String(128)), Column("mode", String(8)), Column("effect", String(16)), Column("count", Integer),
    Column("first_ts", String(32)), Column("last_ts", String(32), index=True), Column("trace_id", String(64)), Column("event_id", String(64)),
    Column("handled_by", String(128)), Column("note", Text),
    Column("risk", String(8)), Column("suggestion", String(16)), Column("risk_reason", Text), Column("factors", JSON), Column("covered_by", String(128)),
    Column("signature", String(100), index=True), Column("handling", String(16)), Column("handled_at", String(32)), Column("draft_rule", String(80)),
    # 归到哪个事件里。空着是还没归，空串是升级前就处理完的
    Column("incident_id", String(32), index=True),
)
confirmations = Table(
    "confirmations", md, Column("id", String(32), primary_key=True), Column("status", String(16), index=True), Column("created_at", String(32)),
    Column("expires_at", String(32)), Column("user_id", String(128), index=True), Column("user_name", String(128)), Column("app_id", String(64)),
    Column("agent_id", String(128)), Column("server", String(64)), Column("tool", String(128)), Column("args_hash", String(64)),
    Column("key_params", JSON), Column("reason", Text), Column("rule_id", String(64)), Column("trace_id", String(64)),
    Column("token_hash", String(64)), Column("decided_at", String(32)), Column("redeemed_at", String(32)),
)
discovered = Table(
    "discovered", md, Column("key", String(200), primary_key=True), Column("kind", String(16)), Column("name", String(160)),
    Column("source", String(32)), Column("status", String(16)), Column("count", Integer), Column("first_ts", String(32)),
    Column("last_ts", String(32)), Column("detail", Text),
)
# ---------- 身份与凭据（FR-15、FR-16、FR-20） ----------

connectors = _doc("connectors")
# 长期凭据登记：只有引用、指纹和状态，没有值
credentials = Table(
    "credentials", md, Column("id", String(32), primary_key=True), Column("ref", String(400), unique=True, nullable=False), Column("name", String(160)),
    Column("kind", String(24)), Column("owner", String(128)), Column("replaceable", String(8)), Column("expires_at", String(32)), Column("rotate_days", Integer),
    Column("status", String(16)), Column("fingerprint", String(64)), Column("version", Integer), Column("rotated_at", String(32)), Column("checked_at", String(32)),
    Column("check_result", String(200)), Column("verified", String(16)), Column("old_fingerprint", String(64)), Column("old_version", Integer), Column("log", JSON),
    Column("noticed", String(80)), Column("created_at", String(32)),
)
# 散落的明文密钥：只有指纹和位置
secrets = Table(
    "secrets", md, Column("id", String(64), primary_key=True), Column("fingerprint", String(64), index=True), Column("category", String(40)), Column("source", String(160), index=True),
    Column("path", String(500)), Column("line", Integer), Column("owner", String(128)), Column("status", String(16), index=True), Column("note", Text), Column("present", Boolean),
    Column("first_seen", String(32)), Column("last_seen", String(32)), Column("handled_by", String(128)), Column("handled_at", String(32)),
)
revocations = Table(
    "revocations", md, Column("kind", String(8), primary_key=True), Column("id", String(160), primary_key=True), Column("since", Integer), Column("ts", String(32)),
    Column("actor_name", String(128)), Column("reason", Text),
)
# 身份系统同步过来的员工目录
users = Table(
    "users", md, Column("id", String(64), primary_key=True), Column("external_id", String(160), index=True), Column("user_name", String(160), index=True),
    Column("display_name", String(160)), Column("emails", JSON), Column("department", String(160)), Column("active", Boolean), Column("deleted", Boolean), Column("updated_at", String(32)),
)
# 每个 Agent、应用最近什么时候用过、从哪里用、每小时用多少次
activity = Table(
    "activity", md, Column("kind", String(8), primary_key=True), Column("id", String(160), primary_key=True), Column("first_ts", String(32)), Column("last_ts", String(32)),
    Column("calls", Integer), Column("noticed", String(32)),
)
sources = Table(
    "sources", md, Column("kind", String(8), primary_key=True), Column("id", String(160), primary_key=True), Column("source", String(64), primary_key=True),
    Column("first_ts", String(32)), Column("last_ts", String(32)), Column("calls", Integer),
)
usage_hours = Table(
    "usage_hours", md, Column("kind", String(8), primary_key=True), Column("id", String(160), primary_key=True), Column("hour", String(13), primary_key=True), Column("calls", Integer),
)
sts_keys = Table("sts_keys", md, Column("kid", String(64), primary_key=True), Column("jwk", JSON, nullable=False), Column("seen_at", String(32)))
# ---------- 流程审批的 IM 通道和通知（FR-51） ----------

im_channels, notify_routes = _doc("im_channels"), _doc("notify_routes")
channel_state = Table(
    "channel_state", md, Column("id", String(32), primary_key=True), Column("status", String(8)), Column("error", String(300)), Column("checked_at", String(32)),
    Column("callback_at", String(32)), Column("bad_at", String(32)), Column("bad_reason", String(200)), Column("bad_count", Integer),
)
# 平台账号和 IM 账号的对应关系，由本人登录后发卡片给自己、在 IM 里点一下建立
bindings = Table(
    "bindings", md, Column("channel", String(32), primary_key=True), Column("user_id", String(128), primary_key=True), Column("user_name", String(128)), Column("im_user", String(160)),
    Column("approver", Boolean), Column("proven", Boolean), Column("bound_at", String(32)), UniqueConstraint("channel", "im_user"),
)
approvals = Table(
    "approvals", md, Column("id", String(32), primary_key=True), Column("route", JSON, nullable=False), Column("level", Integer), Column("user_id", String(128)), Column("user_name", String(128)),
    Column("deadline", String(32)), Column("degraded", String(300)), Column("im_user", String(160)), Column("reference", String(160)),
)
# 待发和已发的 IM 卡片、邮件
deliveries = Table(
    "deliveries", md, Column("id", String(32), primary_key=True), Column("kind", String(8)), Column("channel", String(32)), Column("approval_id", String(32), index=True), Column("to", JSON),
    Column("user_id", String(128)), Column("user_name", String(128)), Column("level", String(60)), Column("payload", JSON), Column("status", String(12), index=True), Column("attempts", Integer),
    Column("next_at", String(32)), Column("created_at", String(32)), Column("sent_at", String(32)), Column("error", String(300)), Column("message_id", String(200)), Column("clicked_at", String(32)),
    Column("result", String(200)),
)
# ---------- 角色、权限和双人授权（FR-37、FR-38） ----------

domains, settings = _doc("domains"), _doc("settings")
people = Table("people", md, Column("id", String(128), primary_key=True), Column("name", String(128)), Column("idp_roles", JSON), Column("last_seen", String(32)))
# 收回和到期的也留着，能查到谁在什么时候有过什么权限。domains 为空表示全部范围
role_assignments = Table(
    "role_assignments", md, Column("id", String(32), primary_key=True), Column("user_id", String(128), index=True), Column("user_name", String(128)), Column("role", String(16)),
    Column("domains", JSON(none_as_null=True)), Column("expires_at", String(32)), Column("reason", Text), Column("granted_by", String(128)), Column("granted_name", String(128)),
    Column("created_at", String(32)), Column("revoked_at", String(32)), Column("revoked_name", String(128)),
)
unmask_grants = Table(
    "unmask_grants", md, Column("id", String(32), primary_key=True), Column("status", String(12), index=True), Column("viewer_id", String(128)), Column("viewer_name", String(128)),
    Column("apps", JSON), Column("trace_id", String(64)), Column("hours", Integer), Column("reason", Text), Column("requested_by", String(128)), Column("requested_name", String(128)),
    Column("created_at", String(32)), Column("decided_by", String(128)), Column("decided_name", String(128)), Column("decided_at", String(32)), Column("comment", Text),
    Column("expires_at", String(32)), Column("ended_at", String(32)), Column("views", Integer),
)
# 原文只有密文，到期删除。不进审计链，也不转发 SIEM
originals = Table(
    "originals", md, Column("event_id", String(64), primary_key=True), Column("app_id", String(64), index=True), Column("trace_id", String(64)), Column("ts", String(32)),
    Column("expires_at", String(32), index=True), Column("kid", String(16)), Column("nonce", String(24)), Column("data", Text), Column("cut", Boolean),
)
# 分配角色、调整权限要另一个人确认后才生效
access_requests = Table(
    "access_requests", md, Column("id", String(32), primary_key=True), Column("kind", String(12)), Column("payload", JSON, nullable=False), Column("summary", Text), Column("reason", Text),
    Column("status", String(12), index=True), Column("target", String(128)), Column("requested_by", String(128)), Column("requested_name", String(128)), Column("created_at", String(32)),
    Column("decided_by", String(128)), Column("decided_name", String(128)), Column("decided_at", String(32)), Column("comment", Text),
)
# ---------- 误拦申诉、服务商临时访问 ----------

appeals = Table(
    "appeals", md, Column("id", String(32), primary_key=True), Column("status", String(12), index=True), Column("event_id", String(64), index=True), Column("trace_id", String(64)),
    Column("app_id", String(64)), Column("agent_id", String(128)), Column("server", String(64)), Column("checkpoint", String(4)), Column("rule_id", String(64), index=True), Column("rule_name", String(128)),
    Column("excerpt", Text), Column("user_id", String(128), index=True), Column("user_name", String(128)), Column("impact", String(8)), Column("note", Text), Column("created_at", String(32)),
    Column("due_at", String(32)), Column("late", Boolean), Column("handled_by", String(128)), Column("handled_at", String(32)), Column("reply", Text), Column("change_id", String(32)),
)
exemptions = Table(
    "exemptions", md, Column("id", String(32), primary_key=True), Column("appeal_id", String(32)), Column("rule_id", String(64)), Column("app_id", String(64)), Column("user_id", String(128)),
    Column("until", String(32), index=True), Column("created_at", String(32)), Column("ended_at", String(32)), Column("ended_by", String(128)),
)
vendor_grants = Table(
    "vendor_grants", md, Column("id", String(32), primary_key=True), Column("status", String(12), index=True), Column("user_id", String(128), index=True), Column("user_name", String(128)),
    Column("fns", JSON, nullable=False), Column("hours", Integer), Column("reason", Text), Column("ticket", String(80)), Column("created_at", String(32)), Column("starts_at", String(32)),
    Column("expires_at", String(32)), Column("renewals", Integer), Column("renewal", JSON(none_as_null=True)), Column("ended_at", String(32)), Column("ended_by", String(128)), Column("change_id", String(32)),
)
# ---------- 污点标记、一次任务的调用计数、风险分、红队 ----------

# 哪个 Agent 替哪个人读过外部内容，到什么时候为止。编号是哈希
taints = Table("taints", md, Column("id", String(32), primary_key=True), Column("server", String(64)), Column("until", String(32), index=True))
task_state = Table(
    "task_state", md, Column("id", String(64), primary_key=True), Column("agent_id", String(128), index=True), Column("first_ts", String(32)), Column("last_ts", String(32), index=True),
    Column("doc", JSON, nullable=False),
)
# 每个 Agent 每天留一份风险分，能回看怎么变的
score_history = Table(
    "score_history", md, Column("agent_id", String(64), primary_key=True), Column("day", String(10), primary_key=True), Column("total", Integer), Column("level", String(8)), Column("doc", JSON, nullable=False),
)
findings = Table(
    "findings", md, Column("id", String(32), primary_key=True), Column("agent_id", String(64), index=True), Column("title", String(200)), Column("severity", String(8)), Column("channel", String(12)),
    Column("input", JSON, nullable=False), Column("source", String(40)), Column("note", Text), Column("status", String(12), index=True), Column("created_at", String(32)), Column("created_name", String(128)),
    Column("fixed_at", String(32)), Column("fixed_name", String(128)), Column("fixed_note", Text), Column("tested_at", String(32)), Column("result", JSON(none_as_null=True)), Column("log", JSON),
)
redteam_runs = Table(
    "redteam_runs", md, Column("id", String(32), primary_key=True), Column("kind", String(12), index=True), Column("agent_id", String(64), index=True), Column("reason", String(200)), Column("status", String(12)),
    Column("started_at", String(32), index=True), Column("finished_at", String(32)), Column("actor_name", String(128)), Column("doc", JSON, nullable=False),
)
# ---------- 事件中心、外部方、语言 ----------

incidents = Table(
    "incidents", md, Column("id", String(32), primary_key=True), Column("trace_id", String(64), index=True), Column("title", String(300)), Column("level", String(8)), Column("status", String(12), index=True),
    Column("created_at", String(32)), Column("updated_at", String(32), index=True), Column("app_id", String(64)), Column("agent_id", String(128)), Column("user_id", String(128)), Column("user_name", String(128)),
    Column("server", String(64)), Column("tool", String(128)), Column("credential", String(400)), Column("marks", JSON), Column("waiting", JSON(none_as_null=True)), Column("log", JSON), Column("push", JSON(none_as_null=True)),
    Column("first_handled_at", String(32)), Column("verdict", String(16)), Column("cause", String(16)), Column("cause_note", Text), Column("closed_at", String(32)), Column("closed_by", String(128)),
)
partners = _doc("partners")
analysis_runs = Table(
    "analysis_runs", md, Column("id", String(32), primary_key=True), Column("ts", String(32), index=True), Column("user_id", String(128)), Column("user_name", String(128)), Column("purpose", Text), Column("doc", JSON, nullable=False),
    Column("taken", Integer),
)
# 每种语言每天多少次请求，以及有没有检测模型支持
lang_daily = Table(
    "lang_daily", md, Column("day", String(10), primary_key=True), Column("lang", String(8), primary_key=True), Column("app_id", String(64), primary_key=True), Column("calls", Integer), Column("last_ts", String(32)),
)
# 租户清单，只在主租户里用
tenants = _doc("tenants")
heartbeats = Table("heartbeats", md, Column("component", String(32), primary_key=True), Column("ts", String(32)), Column("revision", Integer))
kv = Table("kv", md, Column("k", String(64), primary_key=True), Column("v", Text))

# 已有流量的应用，关键设置的改动等安全管理员确认
app_changes = Table("app_changes", md, Column("app_id", String(64), primary_key=True), Column("changes", JSON, nullable=False), Column("by", String(128)), Column("by_name", String(128)), Column("at", String(32)))
# 子令牌的签名密钥，私钥是密文
signing_keys = Table("signing_keys", md, Column("kid", String(64), primary_key=True), Column("jwk", JSON, nullable=False), Column("secret", JSON, nullable=False), Column("active_at", String(32)), Column("retire_at", String(32)))
# 控制台会话。只存会话编号的哈希
sessions = Table(
    "sessions", md, Column("id", String(64), primary_key=True), Column("user_id", String(128), index=True), Column("claims", JSON, nullable=False), Column("created_at", String(32)),
    Column("seen_at", String(32)), Column("expires_at", String(32), index=True), Column("agent", String(200)),
)

leases = Table("leases", md, Column("name", String(40), primary_key=True), Column("node", String(32)), Column("until", Float))

INDEXED = [c.name for c in events.c if c.name not in ("seq", "payload", "prev_hash", "hash")]


def _engine(settings: Settings, tenant: str, limits: bool = True):
    """每个租户可以用单独的库（AIGS_DB_URL_<租户编号大写>），满足数据驻留要求；没有单独设的，用同一个库里的不同模式。"""
    own = os.environ.get(f"AIGS_DB_URL_{tenant.upper().replace('-', '_')}", "")
    raw = own or settings.db_url
    if not raw:
        folder = Path(settings.data_dir)
        folder.mkdir(parents=True, exist_ok=True)
        raw = f"sqlite:///{folder.resolve() / 'control.db'}"
    url = make_url(raw)
    if url.get_backend_name() == "sqlite":
        if tenant != MAIN and not own and settings.db_url:
            # SQLite 没有模式，几个租户不能共用一个文件：跟着集团的库放在旁边，各用各的
            if url.database in (None, "", ":memory:"):
                raise RuntimeError("内存里的 SQLite 不能用于多个租户")
            base = Path(url.database)
            url = url.set(database=str(base.with_name(f"{base.stem}-{tenant}{base.suffix}")))
        engine = create_engine(url)

        @event.listens_for(engine, "connect")
        def _pragma(conn, _):
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=15000")
            conn.isolation_level = None  # 事务由下面开

        @event.listens_for(engine, "begin")
        def _begin(conn):
            # 写事务一开始就拿写锁。先读后写的话，另一个进程（归档、迁移）可能在中间插进来，审计链就断了
            conn.exec_driver_sql("BEGIN IMMEDIATE" if conn.get_execution_options().get("aigs_write") else "BEGIN")
        return engine, None
    if url.get_backend_name() != "postgresql":
        raise RuntimeError("数据库只支持 PostgreSQL 和 SQLite")
    url = url.set(drivername="postgresql+pg8000")
    if path := os.environ.get("AIGS_DB_PASSWORD_FILE", ""):
        url = url.set(password=Path(path).read_text("utf-8").strip())
    args: dict = {}
    mode = os.environ.get("AIGS_DB_TLS", "off")
    if mode not in ("off", "verify"):
        raise RuntimeError("AIGS_DB_TLS 只能是 off 或 verify")
    if mode == "verify":
        args["ssl_context"] = ssl.create_default_context(cafile=os.environ.get("AIGS_DB_CA") or None)
    size = int(os.environ.get("AIGS_DB_POOL", "10"))
    # pool_pre_ping：主备切换之后，旧连接已经断开，用之前先试一下
    engine = create_engine(url, connect_args=args, pool_size=size, max_overflow=size, pool_pre_ping=True, pool_recycle=1800, pool_timeout=10)
    schema = None if own else "aigs_" + tenant.replace("-", "_")
    if limits:
        # 单条查询有上限：一个没走索引的查询不能一直占着连接
        @event.listens_for(engine, "connect")
        def _limits(conn, _):
            cur = conn.cursor()
            cur.execute(f"set statement_timeout = '{int(os.environ.get('AIGS_DB_STATEMENT_SECONDS', '30'))}s'")
            cur.execute("set idle_in_transaction_session_timeout = '60s'")
            cur.close()
            conn.commit()
    return engine.execution_options(schema_translate_map={None: schema}) if schema else engine, schema


class Store:
    """一个租户的控制面存储。生产用 PostgreSQL，开发和演示用 SQLite。

    每个租户有自己的一套表（单独的模式或单独的库）、自己的审计链和策略版本号，写代码时不用处处带租户条件，也就不会漏。
    """

    def __init__(self, settings: Settings, tenant: str = MAIN, check: bool = True):
        from . import migrate
        settings = settings.for_tenant(tenant) if tenant != MAIN else settings
        tenant = settings.tenant
        self.settings, self.hash_key, self.tenant = settings, settings.hash_key, tenant
        self.engine, self.schema = _engine(settings, tenant, check)
        self.pg = self.engine.dialect.name == "postgresql"
        self.lock_key = int.from_bytes(hashlib.sha256(f"aigs|{self.schema}".encode()).digest()[:8], "big", signed=True)
        # 审计链要求顺序写入，所以写事务串行：进程内用锁，多个控制面实例之间用数据库的事务级咨询锁
        self.lock = threading.RLock()
        self.node = uuid.uuid4().hex[:12]
        self._held: dict[str, tuple[float, bool]] = {}
        self._written = 0  # 上次检查分区之后写了多少条
        self.usual: dict = {}  # 每个 Agent、应用平时的用量，见 nhi._usual
        if check:
            auto = os.environ.get("AIGS_AUTO_MIGRATE", "" if self.pg else "true").lower() == "true"
            migrate.ensure(self, auto)

    def read(self):
        return self.engine.connect()

    def write(self):
        return _Tx(self)

    def lease(self, name: str, seconds: float = 30) -> bool:
        """后台任务的租约：多个控制面实例里同一时间只有一个在做。拿着租约的实例挂掉，到期后别的实例接手。"""
        now, t = time.time(), leases
        at, mine = self._held.get(name, (0.0, False))
        if now - at < (seconds / 3 if mine else 3):
            return mine  # 刚续过，或刚看过不是自己的，不用每次都写库
        with self.write() as c:
            row = c.execute(select(t).where(t.c.name == name)).first()
            mine = not row or row.node == self.node or row.until <= now
            if mine:
                v = {"node": self.node, "until": now + seconds}
                if c.execute(t.update().where(t.c.name == name).values(**v)).rowcount == 0:
                    c.execute(insert(t).values(name=name, **v))
        self._held[name] = (now, mine)
        return mine

    def release(self):
        """正常停机时交出租约，别的实例不用等到期。"""
        self._held.clear()
        with self.write() as c:
            c.execute(delete(leases).where(leases.c.node == self.node))

    def ping(self):
        with self.engine.connect() as c:
            c.execute(text("select 1"))

    def get_kv(self, c: Connection, k: str, default: str = "") -> str:
        v = c.execute(select(kv.c.v).where(kv.c.k == k)).scalar()
        return default if v is None else v

    def set_kv(self, c: Connection, k: str, v: str):
        if c.execute(kv.update().where(kv.c.k == k).values(v=v)).rowcount == 0:
            c.execute(insert(kv).values(k=k, v=v))

    def bump(self, c: Connection) -> int:
        rev = int(self.get_kv(c, "revision", "0")) + 1
        self.set_kv(c, "revision", str(rev))
        return rev

    def append_event(self, c: Connection, e: dict) -> bool:
        return bool(self.append_events(c, [e]))

    def append_events(self, c: Connection, batch: list[dict]) -> list[dict]:
        """写入审计链：每条记录的哈希包含上一条的哈希，中间改一条或删一条都能校验出来。返回真正写进去的，重复上报的不算。"""
        # 同一条重复上报时，编号和时间都一样。按时间查重：时间的索引是递增的，老的段一眼就能排除；按随机编号查要翻遍每一段
        known = set(c.execute(select(events.c.id).where(events.c.ts.in_({e["ts"] for e in batch if e.get("ts")}))).scalars())
        fresh = []
        for e in batch:
            if e["id"] not in known:
                known.add(e["id"])
                fresh.append(e)
        if not fresh:
            return []
        last = c.execute(select(events.c.hash).order_by(events.c.seq.desc()).limit(1)).scalar() or self.get_kv(c, "chain_anchor")
        rows = []
        for e in fresh:
            for k in INDEXED:
                # 拆出来建索引的列不能太长，也不能有 NUL；先改原始记录，两边保持一致
                e.setdefault("tenant", self.tenant)
                if isinstance(e.get(k), str) and (len(e[k]) > 300 or "\0" in e[k]):
                    e[k] = e[k].replace("\0", "")[:300]
            payload = json.dumps(e, ensure_ascii=False, sort_keys=True)
            h = keyed_hash(self.hash_key, last + payload)
            rows.append({**{k: e.get(k) for k in INDEXED}, "payload": payload, "prev_hash": last, "hash": h})
            last = h
        insert_many(c, events, rows)
        if self.pg and (written := self._written + len(rows)) >= PARTITION // 4:
            self._extend(c)  # 每小时也会检查一次；这里防的是突然来了特别多
            written = 0
        if self.pg:
            self._written = written
        # 记住链尾，删掉最后几条也能发现
        self.set_kv(c, "chain_count", str(int(self.get_kv(c, "chain_count", "0")) + len(rows)))
        return fresh

    def verify_chain(self, c: Connection) -> dict:
        """一次校验到底，给测试、搬迁和记录不多时用。"""
        state = {"checked": 0, "seq": 0, "hash": self.get_kv(c, "chain_anchor"), "broken_at": None}
        while self._verify_part(c, state):
            pass
        return self._verdict(c, state)

    def _verify_part(self, c: Connection, state: dict, size: int = 5000) -> bool:
        """接着上次的位置再校验一段。返回还有没有下一段。"""
        rows = c.execute(select(events).where(events.c.seq > state["seq"]).order_by(events.c.seq).limit(size)).all()
        for row in rows:
            # 查询和导出筛选用的是拆出来的列，也要和原始记录对得上，否则改了列就能把记录藏起来
            doc = json.loads(row.payload) if row.prev_hash == state["hash"] and keyed_hash(self.hash_key, state["hash"] + row.payload) == row.hash else None
            if doc is None or any(doc.get(k) != row._mapping[k] for k in INDEXED):
                state["broken_at"] = row.seq
                return False
            state |= {"hash": row.hash, "seq": row.seq, "checked": state["checked"] + 1}
        return len(rows) == size

    def _verdict(self, c: Connection, state: dict) -> dict:
        if state["broken_at"] is None:
            # 校验期间还在写新记录，只和校验到的位置比
            expect = int(self.get_kv(c, "chain_count", "0")) - (c.execute(select(func.count()).select_from(events).where(events.c.seq > state["seq"])).scalar() or 0)
            if expect != state["checked"]:
                state["broken_at"] = state["seq"] + 1
        return {"ok": state["broken_at"] is None, "checked": state["checked"], "broken_at": state["broken_at"]}

    def _sign(self, m: dict) -> str:
        return keyed_hash(self.hash_key, "mark|" + "|".join(str(m[k]) for k in ("start", "start_hash", "seq", "hash", "n", "checked_at")))

    def put_mark(self, c: Connection, m: dict):
        c.execute(delete(chain_marks).where(chain_marks.c.seq == m["seq"]))
        c.execute(insert(chain_marks).values(**m, sig=self._sign(m)))

    def marks(self, c: Connection) -> list[dict]:
        """从链的起点开始、首尾相接、签名正确的那些段。中间断开的，后面的都不算，重新校验。"""
        out, seq, last = [], None, self.get_kv(c, "chain_anchor")
        for r in c.execute(select(chain_marks).order_by(chain_marks.c.seq)):
            m = dict(r._mapping)
            sig = m.pop("sig")
            if sig != self._sign(m) or m["start_hash"] != last or seq is not None and m["start"] != seq:
                break
            out.append(m)
            seq, last = m["seq"], m["hash"]
        return out

    def check_mark(self, m: dict, held: str = "") -> int | None:
        """重新校验一段，返回第一条对不上的序号，没有就是空。"""
        state = {"checked": 0, "seq": m["start"], "hash": m["start_hash"], "broken_at": None}
        while state["checked"] < m["n"] and (not held or self.lease(held, 60)):
            with self.read() as c:
                more = self._verify_part(c, state, min(5000, m["n"] - state["checked"]))
            if state["broken_at"] is not None:
                return state["broken_at"]
            if not more:
                break
        return None if (state["seq"], state["hash"], state["checked"]) == (m["seq"], m["hash"], m["n"]) else state["seq"] + 1

    def verify_in_parts(self, again: float = 1 / 30) -> dict:
        """记录多时在后台分段校验，每段一个短事务。结果存起来给页面和监控看。

        新写的全部校验；以前校验过的，每次重查其中一部分（默认三十分之一，最久没查的先查），所以每天做一次，30 天内每条都会再查一遍。
        """
        with self.read() as c:
            marks = self.marks(c)
            anchor = self.get_kv(c, "chain_anchor")
        state = {"checked": 0, "seq": marks[-1]["seq"] if marks else 0, "hash": marks[-1]["hash"] if marks else anchor, "broken_at": None}
        began, held, more, todo, fresh, old = now_iso(), sum(m["n"] for m in marks), True, 0, [], []
        begin, tell = {"start": state["seq"], "start_hash": state["hash"], "done": 0}, 0.0
        while more and self.lease("chain", 60):
            with self.read() as c:
                more = self._verify_part(c, state)
            if more and state["checked"] - begin["done"] >= MARK:
                m = {"start": begin["start"], "start_hash": begin["start_hash"], "seq": state["seq"], "hash": state["hash"], "n": state["checked"] - begin["done"], "checked_at": now_iso()}
                with self.write() as c:
                    self.put_mark(c, m)
                fresh.append(m)
                begin = {"start": state["seq"], "start_hash": state["hash"], "done": state["checked"]}
            if time.monotonic() > tell:  # 几秒记一次进度，不和写审计抢锁
                tell = time.monotonic() + 3
                self._save_verify({"running": True, "checked": held + state["checked"], "started_at": began, "updated_at": now_iso()})
        if more:
            return {}  # 正在归档，或别的实例在校验
        with self.read() as c:
            out = self._verdict(c, {**state, "checked": held + state["checked"]})
        if out["ok"]:
            old = sorted(marks, key=lambda m: m["checked_at"])
            for m in old[:math.ceil(len(old) * again)]:
                bad = self.check_mark(m, "chain")
                if bad is not None:
                    with self.read() as c:
                        if not [x for x in self.marks(c) if x == m]:
                            return {}  # 校验到一半，这一段被归档了
                    out |= {"ok": False, "broken_at": bad}
                    break
                todo += m["n"]
                m["checked_at"] = now_iso()
                with self.write() as c:
                    self.put_mark(c, m)
                self._save_verify({"running": True, "checked": out["checked"], "started_at": began, "updated_at": now_iso()})
        out |= {"running": False, "started_at": began, "finished_at": now_iso(), "fresh": state["checked"], "again": todo, "since": min((m["checked_at"] for m in [*marks, *fresh]), default=began)}
        self._save_verify(out)
        return out

    def extend(self) -> int:
        """提前建好后面的分区。放着不管，几天后写满就写不进去了。"""
        if not self.pg:
            return 0
        with self.write() as c:
            return self._extend(c)

    def _extend(self, c: Connection) -> int:
        last = c.execute(select(func.max(events.c.seq))).scalar() or 0
        return c.execute(text(f"select {self._fn('aigs_extend_events')}(:n)"), {"n": last}).scalar()

    def drop_empty(self, c: Connection, upto: int) -> int:
        """归档之后，整段都空了的分区直接删掉，空间马上还给系统。"""
        return c.execute(text(f"select {self._fn('aigs_drop_events')}(:n)"), {"n": upto}).scalar() if self.pg else 0

    def room(self, c: Connection) -> int | None:
        """还能写多少条。"""
        if not self.pg:
            return None
        return c.execute(text(f"select max(hi) from {self._fn('event_parts')}")).scalar() - (c.execute(select(func.max(events.c.seq))).scalar() or 0)

    def _fn(self, name: str) -> str:
        return f'"{self.schema}".{name}' if self.schema else name

    def _save_verify(self, v: dict):
        with self.write() as c:
            self.set_kv(c, "verify", json.dumps(v))

    def last_verify(self, c: Connection) -> dict:
        return json.loads(self.get_kv(c, "verify", "{}"))


class _Tx:
    def __init__(self, store: Store):
        self.store = store

    def __enter__(self) -> Connection:
        self.store.lock.acquire()
        try:
            self.ctx = self.store.engine.execution_options(aigs_write=True).begin()
            c = self.ctx.__enter__()
            if self.store.pg:
                try:
                    c.execute(text("set local lock_timeout = '15s'"))
                    c.execute(text("select pg_advisory_xact_lock(:k)"), {"k": self.store.lock_key})
                except BaseException:
                    self.ctx.__exit__(*sys.exc_info())
                    raise
            return c
        except BaseException:
            self.store.lock.release()
            raise

    def __exit__(self, *a):
        try:
            return self.ctx.__exit__(*a)
        finally:
            self.store.lock.release()


def _pg_rows(c: Connection, t: Table, rows: list[dict], tail: str = ""):
    """PostgreSQL 批量写入：整批作为一个 JSON 参数传过去，由数据库展开。一条语句写几百行时，比逐个绑定参数快几倍。"""
    schema = (c.get_execution_options().get("schema_translate_map") or {}).get(None)
    q = c.dialect.identifier_preparer.quote
    cols = [x for x in t.columns if x.name in rows[0]]
    kinds = ((Str, 'text'), (Text, "text"), (Float, "float8"), (Boolean, "boolean"), (BigInteger, "bigint"), (Integer, "bigint"), (JSON, "json"))
    names = ", ".join(q(x.name) for x in cols)
    shape = ", ".join(f"{q(x.name)} {next(k for kind, k in kinds if isinstance(x.type, kind))}" for x in cols)
    clean = [{k: v.replace("\0", "") if isinstance(v, str) else v for k, v in r.items()} for r in rows]
    c.execute(text(f"insert into {q(schema) + '.' if schema else ''}{q(t.name)} ({names}) select {names} from json_to_recordset(cast(:rows as json)) as x({shape}){tail}"), {"rows": json.dumps(clean, ensure_ascii=False)})


def insert_many(c: Connection, table: Table, rows: list[dict], size: int = 200):
    """一条语句写多行。逐行写的话，每行都要和数据库往返一次。每行的字段要相同。"""
    for i in range(0, len(rows), size):
        if c.dialect.name == "postgresql":
            _pg_rows(c, table, rows[i:i + size])
        else:
            c.execute(insert(table).values(rows[i:i + size]))


def add_many(c: Connection, table: Table, keys: tuple[str, ...], rows: list[dict], add: str = "calls", latest: tuple[str, ...] = ("last_ts",), clear: tuple[str, ...] = ()):
    """批量计数：有就累加，没有就新建。同一批里键不能重复。"""
    latest = tuple(k for k in latest if k in table.c)
    for i in range(0, len(rows), 200):
        if c.dialect.name == "postgresql":
            sets = [f'"{add}" = "{table.name}"."{add}" + excluded."{add}"', *(f'"{k}" = excluded."{k}"' for k in latest), *(f'"{k}" = null' for k in clear)]
            _pg_rows(c, table, rows[i:i + 200], f" on conflict ({', '.join(keys)}) do update set {', '.join(sets)}")
        else:
            from sqlalchemy.dialects import sqlite
            q = sqlite.insert(table).values(rows[i:i + 200])
            c.execute(q.on_conflict_do_update(index_elements=list(keys), set_={add: table.c[add] + q.excluded[add], **{k: q.excluded[k] for k in latest}, **{k: None for k in clear}}))


def put_doc(c: Connection, table: Table, doc_id: str, doc: dict):
    values = {"doc": doc, "updated_at": now_iso()}
    if c.execute(table.update().where(table.c.id == doc_id).values(**values)).rowcount == 0:
        c.execute(insert(table).values(id=doc_id, **values))


def get_doc(c: Connection, table: Table, doc_id: str) -> dict | None:
    return c.execute(select(table.c.doc).where(table.c.id == doc_id)).scalar()


def all_docs(c: Connection, table: Table) -> list[dict]:
    return list(c.execute(select(table.c.doc).order_by(table.c.id)).scalars())
