import json
import threading
from pathlib import Path

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    Float,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    insert,
    select,
)
from sqlalchemy.engine import Connection

from ..common import keyed_hash, now_iso
from ..settings import Settings

md = MetaData()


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
    "activations", md, Column("n", Integer, primary_key=True, autoincrement=True), Column("rule_id", String(64), index=True), Column("version", Integer),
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
)
events = Table(
    "events", md, Column("seq", Integer, primary_key=True, autoincrement=True), Column("id", String(64), unique=True, nullable=False),
    Column("ts", String(32), index=True), Column("event_type", String(32), index=True), Column("trace_id", String(64), index=True),
    Column("checkpoint", String(4)), Column("app_id", String(64)), Column("agent_id", String(128)), Column("user_id", String(128)),
    Column("server", String(64)), Column("tool", String(128)), Column("decision", String(16)), Column("effect", String(16)),
    Column("mode", String(8)), Column("rule_id", String(64)), Column("severity", String(8)), Column("latency_ms", Float),
    Column("payload", Text, nullable=False), Column("prev_hash", String(64)), Column("hash", String(64)),
)
Index("ix_events_filter", events.c.app_id, events.c.agent_id, events.c.ts)
rule_hits = Table(
    "rule_hits", md, Column("n", Integer, primary_key=True, autoincrement=True), Column("event_id", String(64)),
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
heartbeats = Table("heartbeats", md, Column("component", String(32), primary_key=True), Column("ts", String(32)), Column("revision", Integer))
kv = Table("kv", md, Column("k", String(64), primary_key=True), Column("v", Text))

INDEXED = [c.name for c in events.c if c.name not in ("seq", "payload", "prev_hash", "hash")]


class Store:
    """控制面存储。首批用 SQLite 单实例；表结构只用通用类型，换 PostgreSQL 只改连接串。"""

    def __init__(self, settings: Settings):
        self.settings, self.hash_key = settings, settings.hash_key
        url = settings.db_url
        if not url:
            Path(settings.data_dir).mkdir(parents=True, exist_ok=True)
            url = f"sqlite:///{Path(settings.data_dir).resolve() / 'control.db'}"
        self.engine = create_engine(url)
        if url.startswith("sqlite"):
            @event.listens_for(self.engine, "connect")
            def _pragma(conn, _):
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA busy_timeout=5000")
        md.create_all(self.engine)
        # 审计链要求顺序写入，所有写事务串行
        self.lock = threading.RLock()

    def read(self):
        return self.engine.connect()

    def write(self):
        return _Tx(self)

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
        """写入审计链：每条记录的哈希包含上一条的哈希，中间改一条或删一条都能校验出来。"""
        if c.execute(select(events.c.seq).where(events.c.id == e["id"])).first():
            return False
        last = c.execute(select(events.c.hash).order_by(events.c.seq.desc()).limit(1)).scalar() or ""
        payload = json.dumps(e, ensure_ascii=False, sort_keys=True)
        c.execute(insert(events).values(
            **{k: e.get(k) for k in INDEXED}, payload=payload, prev_hash=last, hash=keyed_hash(self.hash_key, last + payload)))
        # 记住链尾，删掉最后几条也能发现
        self.set_kv(c, "chain_count", str(int(self.get_kv(c, "chain_count", "0")) + 1))
        return True

    def verify_chain(self, c: Connection) -> dict:
        prev, n = "", 0
        for row in c.execute(select(events).order_by(events.c.seq)):
            # 查询和导出筛选用的是拆出来的列，也要和原始记录对得上，否则改了列就能把记录藏起来
            if row.prev_hash != prev or keyed_hash(self.hash_key, prev + row.payload) != row.hash or any(json.loads(row.payload).get(k) != row._mapping[k] for k in INDEXED):
                return {"ok": False, "checked": n, "broken_at": row.seq}
            prev = row.hash
            n += 1
        expect = int(self.get_kv(c, "chain_count", "0"))
        return {"ok": n == expect, "checked": n, "broken_at": None if n == expect else n + 1}


class _Tx:
    def __init__(self, store: Store):
        self.store = store

    def __enter__(self) -> Connection:
        self.store.lock.acquire()
        try:
            self.ctx = self.store.engine.begin()
            return self.ctx.__enter__()
        except BaseException:
            self.store.lock.release()
            raise

    def __exit__(self, *a):
        try:
            return self.ctx.__exit__(*a)
        finally:
            self.store.lock.release()


def put_doc(c: Connection, table: Table, doc_id: str, doc: dict):
    values = {"doc": doc, "updated_at": now_iso()}
    if c.execute(table.update().where(table.c.id == doc_id).values(**values)).rowcount == 0:
        c.execute(insert(table).values(id=doc_id, **values))


def get_doc(c: Connection, table: Table, doc_id: str) -> dict | None:
    return c.execute(select(table.c.doc).where(table.c.id == doc_id)).scalar()


def all_docs(c: Connection, table: Table) -> list[dict]:
    return list(c.execute(select(table.c.doc).order_by(table.c.id)).scalars())
