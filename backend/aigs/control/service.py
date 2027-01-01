"""控制面业务逻辑：规则版本、审批、告警、资产登记、操作确认。"""
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, insert, select, update
from sqlalchemy.engine import Connection

from ..common import now_iso, sha256
from ..policy.fingerprint import fingerprint
from ..policy.models import Agent, App, Bundle, Rule, Server, Tool
from . import db
from .presets import BUILTIN, CONTENT

CONFIRM_MINUTES = 5
# 观察期也要告警的内置规则（FR-03、FR-17）
ALWAYS_ALERT = {"c0.unregistered-server", "c0.unreviewed-server", "c0.tool-changed", "c2.shadow-agent"}


class Problem(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def admin_event(store: db.Store, c: Connection, actor: dict, action: str, target: str, detail: str = "", **kw):
    """控制台上所有写操作都进审计（前端 PRD §6）。"""
    store.append_event(c, {
        "id": uuid.uuid4().hex, "ts": now_iso(), "event_type": "admin", "component": "control", "action": action, "target": target,
        "detail": detail, "user_id": actor["id"], "user_name": actor["name"], "user_roles": actor["roles"], "decision": "allow", "effect": "passed", **kw})


SYSTEM = {"id": "system", "name": "系统", "roles": []}


def bootstrap(store: db.Store):
    with store.write() as c:
        for r in BUILTIN + CONTENT:
            if not c.execute(select(db.rules.c.id).where(db.rules.c.id == r.id)).first():
                add_version(store, c, r, SYSTEM, "厂商预置", "初始预置", activate=True, approved_by="出厂配置")


# ---------- 规则 ----------

def add_version(store, c: Connection, rule: Rule, actor: dict, source: str, reason: str, activate=False, approved_by="") -> int:
    row = c.execute(select(db.rules).where(db.rules.c.id == rule.id)).first()
    version = (row.latest_version if row else 0) + 1
    ts = now_iso()
    doc = rule.model_dump(exclude={"version"})
    c.execute(insert(db.rule_versions).values(
        rule_id=rule.id, version=version, doc=doc, source=source, previous=row.active_version if row else None, author=actor["id"],
        author_name=actor["name"], reason=reason, created_at=ts, approved_by=approved_by or None, activated_at=ts if activate else None))
    if row:
        c.execute(update(db.rules).where(db.rules.c.id == rule.id).values(latest_version=version, **({"active_version": version} if activate else {})))
    else:
        c.execute(insert(db.rules).values(id=rule.id, active_version=version if activate else None, latest_version=version, created_at=ts))
    if activate:
        store.bump(c)
    return version


def get_version(c: Connection, rule_id: str, version: int | None):
    if version is None:
        return None
    return c.execute(select(db.rule_versions).where(db.rule_versions.c.rule_id == rule_id, db.rule_versions.c.version == version)).first()


def active_rules(c: Connection) -> list[Rule]:
    v = db.rule_versions
    q = select(v.c.doc, v.c.version).join(db.rules, (db.rules.c.id == v.c.rule_id) & (db.rules.c.active_version == v.c.version)).order_by(v.c.rule_id)
    return [Rule(**{**r.doc, "version": r.version}) for r in c.execute(q)]


def conflicts(c: Connection, rule: Rule) -> list[str]:
    """保存前的重叠检查，只提示不阻止（FR-31）。"""
    out = []
    for r in active_rules(c):
        if r.id == rule.id or r.checkpoint != rule.checkpoint or r.kind != rule.kind or not r.enabled:
            continue

        def overlap(a, b):
            return not a or not b or bool(set(a) & set(b))
        if not all(overlap(getattr(r.scope, f), getattr(rule.scope, f)) for f in ("apps", "agents", "servers", "tools", "destinations")):
            continue
        if rule.kind == "tool_grant":
            out.append(f"与「{r.name}」授权了同一工具：任一规则放行即放行")
        elif rule.kind == "content" and overlap(r.categories, rule.categories) and set(r.categories) & set(rule.categories) and r.action != rule.action:
            out.append(f"与「{r.name}」类别重叠但处置不同：同时命中时取更严的一条")
    return out


def propose(store, c: Connection, rule: Rule, actor: dict, reason: str) -> dict:
    existing = c.execute(select(db.rules).where(db.rules.c.id == rule.id)).first()
    if rule.kind == "builtin":
        current = get_version(c, rule.id, existing.active_version) if existing else None
        if not current:
            raise Problem(400, "内置规则不能新建")
        # 内置规则只允许改模式、覆盖范围、启用状态和等级
        rule = Rule(**{**current.doc, **rule.model_dump(include={"mode", "overrides", "enabled", "severity"})})
    elif existing and get_version(c, rule.id, existing.latest_version).doc["kind"] != rule.kind:
        raise Problem(400, "不能改变规则类型，请新建一条")
    c.execute(update(db.changes).where(db.changes.c.rule_id == rule.id, db.changes.c.status == "pending").values(status="superseded", decided_at=now_iso()))
    version = add_version(store, c, rule, actor, "人工编写", reason)
    cid = uuid.uuid4().hex[:12]
    c.execute(insert(db.changes).values(
        id=cid, rule_id=rule.id, version=version, status="pending", author=actor["id"], author_name=actor["name"], reason=reason, created_at=now_iso()))
    admin_event(store, c, actor, "rule.propose", rule.id, f"提交版本 {version}：{reason}", change_id=cid)
    return {"change_id": cid, "version": version, "conflicts": conflicts(c, rule)}


def decide(store, c: Connection, change_id: str, approve: bool, actor: dict, comment: str):
    ch = c.execute(select(db.changes).where(db.changes.c.id == change_id)).first()
    if not ch:
        raise Problem(404, "没有这张审批单")
    if ch.status != "pending":
        raise Problem(409, "这张审批单已经处理过")
    if ch.author == actor["id"]:
        raise Problem(403, "修改人不能审批自己的变更")
    status = "approved" if approve else "rejected"
    c.execute(update(db.changes).where(db.changes.c.id == change_id).values(
        status=status, decided_by=actor["id"], decided_name=actor["name"], decided_at=now_iso(), comment=comment))
    if approve:
        v = db.rule_versions
        c.execute(update(v).where(v.c.rule_id == ch.rule_id, v.c.version == ch.version).values(approved_by=actor["name"], activated_at=now_iso()))
        c.execute(update(db.rules).where(db.rules.c.id == ch.rule_id).values(active_version=ch.version))
        store.bump(c)
    admin_event(store, c, actor, f"change.{status}", ch.rule_id, f"版本 {ch.version} {'通过' if approve else '驳回'}：{comment}", change_id=change_id)


def to_observe(store, c: Connection, rule_id: str, actor: dict, reason: str) -> bool:
    """一键退回观察：立即生效，不走审批，事后留痕。"""
    row = c.execute(select(db.rules).where(db.rules.c.id == rule_id)).first()
    cur = get_version(c, rule_id, row.active_version) if row else None
    if not cur:
        raise Problem(404, "没有这条规则，或它还没有生效")
    if cur.doc["mode"] == "observe" and not cur.doc["overrides"]:
        return False
    v = add_version(store, c, Rule(**{**cur.doc, "mode": "observe", "overrides": []}), actor, "一键退回观察", reason, activate=True, approved_by="免审批")
    admin_event(store, c, actor, "rule.observe", rule_id, f"退回观察模式（版本 {v}）：{reason}")
    return True


def rollback(store, c: Connection, rule_id: str, version: int, actor: dict, reason: str):
    """只切换生效指针，历史版本不改。只能回到曾经生效过的版本（FR-50）。"""
    row = c.execute(select(db.rules).where(db.rules.c.id == rule_id)).first()
    target = get_version(c, rule_id, version) if row else None
    if not target:
        raise Problem(404, "没有这个版本")
    if not target.activated_at:
        raise Problem(409, "这个版本从未生效过，不能回退到它")
    if row.active_version == version:
        raise Problem(409, "这个版本正在生效")
    c.execute(update(db.rules).where(db.rules.c.id == rule_id).values(active_version=version))
    store.bump(c)
    admin_event(store, c, actor, "rule.rollback", rule_id, f"从版本 {row.active_version} 回退到 {version}：{reason}")


# ---------- 下发 ----------

def bundle(store, c: Connection) -> Bundle:
    return Bundle(
        revision=int(store.get_kv(c, "revision", "0")), generated_at=now_iso(), apps=[App(**x) for x in db.all_docs(c, db.apps)],
        agents=[Agent(**x) for x in db.all_docs(c, db.agents)], servers=[Server(**_public(x)) for x in db.all_docs(c, db.servers)], rules=active_rules(c))


def _public(server: dict) -> dict:
    return {**server, "tools": [{k: v for k, v in t.items() if k in Tool.model_fields} for t in server.get("tools", [])]}


# ---------- 事件入库 ----------

def ingest(store, batch: list[dict]) -> int:
    n = 0
    with store.write() as c:
        for e in batch:
            snap = e.pop("tool_snapshot", None)
            if not store.append_event(c, e):
                continue
            n += 1
            for h in e.get("hits") or []:
                c.execute(insert(db.rule_hits).values(event_id=e["id"], rule_id=h["rule_id"], ts=e["ts"], mode=h["mode"], enforced=h["enforced"]))
            _discover(c, e)
            _alert(c, e)
            if snap:
                _tool_changed(store, c, snap)
    return n


def _discover(c: Connection, e: dict):
    if e.get("rule_id") == "c0.unregistered-server":
        kind, name = "mcp_server", e["server"]
    elif e.get("rule_id") == "c2.shadow-agent":
        kind, name = "agent", e.get("agent_id") or f"匿名调用（{e['server']}）"
    else:
        return
    d, key = db.discovered, f"{kind}:{name}"[:200]
    if c.execute(update(d).where(d.c.key == key).values(count=d.c.count + 1, last_ts=e["ts"], detail=e.get("detail", ""))).rowcount == 0:
        c.execute(insert(d).values(key=key, kind=kind, name=name, source="MCP 网关", status="new", count=1, first_ts=e["ts"], last_ts=e["ts"], detail=e.get("detail", "")))


def _alert(c: Connection, e: dict):
    if e.get("event_type") != "checkpoint" or e.get("effect") == "pending":
        return
    failed = e.get("effect") in ("fail_open", "fail_closed")
    hard = e.get("effect") == "blocked" and not e.get("rule_id")
    bad = e.get("decision") in ("deny", "confirm", "strip") and e.get("mode") in ("alert", "block")
    log_only = e.get("mode") == "alert" and e.get("hits")
    if not (failed or hard or bad or log_only or e.get("rule_id") in ALWAYS_ALERT):
        return
    title = ("检测不可用，按故障策略放行" if e["effect"] == "fail_open" else "检测不可用，按故障策略拒绝") if failed else e.get("rule_name") or e.get("detail") or "拦截"
    key = "|".join(str(e.get(k) or "") for k in ("rule_id", "effect", "app_id", "agent_id", "user_id", "server", "tool")) + ("" if e.get("rule_id") else "|" + title)
    a = db.alerts
    row = c.execute(select(a.c.id).where(a.c.key == key, a.c.status == "open")).first()
    common = {"last_ts": e["ts"], "trace_id": e.get("trace_id"), "event_id": e["id"]}
    if row:
        c.execute(update(a).where(a.c.id == row.id).values(count=a.c.count + 1, **common))
    else:
        c.execute(insert(a).values(
            id=uuid.uuid4().hex[:12], key=key, status="open", severity=e.get("severity") or "medium", rule_id=e.get("rule_id"), rule_name=e.get("rule_name"),
            checkpoint=e.get("checkpoint"), title=title, app_id=e.get("app_id"), agent_id=e.get("agent_id"), user_name=e.get("user_name"),
            server=e.get("server"), tool=e.get("tool"), mode=e.get("mode"), effect=e.get("effect"), count=1, first_ts=e["ts"], **common))


def _tool_changed(store, c: Connection, snap: dict):
    """网关发现工具描述变了：转待复审，并留下新描述供前后对比。"""
    doc = db.get_doc(c, db.servers, snap["server"])
    new = snap["tool"]
    if not doc:
        return
    fp = fingerprint(new)
    cand = {"description": new.get("description") or "", "input_schema": new.get("inputSchema") or {}, "fingerprint": fp, "seen_at": now_iso()}
    tool = next((t for t in doc["tools"] if t["name"] == new["name"]), None)
    if tool is None:
        doc["tools"].append({**Tool(name=new["name"], description=cand["description"], input_schema=cand["input_schema"], fingerprint=fp).model_dump(), "candidate": None, "findings": []})
    elif tool.get("candidate", None) and tool["candidate"]["fingerprint"] == fp or tool["fingerprint"] == fp:
        return
    else:
        tool["candidate"] = cand
        if tool["status"] == "approved":
            tool["status"] = "pending"
    db.put_doc(c, db.servers, doc["id"], doc)
    store.bump(c)


# ---------- 操作确认 ----------

def expire_confirmations(store, c: Connection):
    t = db.confirmations
    for row in c.execute(select(t).where(t.c.status.in_(["pending", "approved"]), t.c.expires_at < now_iso())).all():
        c.execute(update(t).where(t.c.id == row.id).values(status="expired", key_params=None, token_hash=None))
        _confirm_event(store, c, row, "expired", "超时未确认，按拒绝处理" if row.status == "pending" else "已确认但未在有效期内执行")


def _confirm_event(store, c, row, result: str, detail: str):
    store.append_event(c, {
        "id": uuid.uuid4().hex, "ts": now_iso(), "event_type": "confirmation", "component": "control", "trace_id": row.trace_id, "checkpoint": "C2",
        "app_id": row.app_id, "agent_id": row.agent_id, "user_id": row.user_id, "user_name": row.user_name, "server": row.server, "tool": row.tool,
        "decision": "allow" if result in ("approved", "redeemed") else "deny", "effect": "passed" if result in ("approved", "redeemed") else "blocked",
        "confirmation_id": row.id, "confirmed_by": row.user_id if result in ("approved", "rejected") else "", "confirm_result": result,
        "confirm_channel": "控制台或业务界面", "rule_id": row.rule_id, "detail": detail})


def create_confirmation(store, c: Connection, req: dict) -> dict:
    now = datetime.now(UTC)
    cid = secrets.token_hex(8)
    expires = (now + timedelta(minutes=CONFIRM_MINUTES)).isoformat(timespec="milliseconds")
    c.execute(insert(db.confirmations).values(id=cid, status="pending", created_at=now_iso(), expires_at=expires, **req))
    return {"id": cid, "expires_at": expires}


def decide_confirmation(store, c: Connection, cid: str, approve: bool, user_id: str) -> dict:
    t = db.confirmations
    expire_confirmations(store, c)
    row = c.execute(select(t).where(t.c.id == cid)).first()
    # 不是发起人时返回 404，不透露这张确认单存在
    if not row or row.user_id != user_id:
        raise Problem(404, "没有需要你确认的这项操作")
    if row.status != "pending":
        raise Problem(409, "这项操作已经处理过或已超时")
    token = secrets.token_urlsafe(24) if approve else ""
    status = "approved" if approve else "rejected"
    # 关键参数只为让本人看清要确认什么，处理完即清除，不长期留原文
    c.execute(update(t).where(t.c.id == cid).values(status=status, decided_at=now_iso(), token_hash=sha256(token) if approve else None, key_params=None))
    _confirm_event(store, c, row, status, "发起人同意" if approve else "发起人拒绝")
    return {"status": status, **({"token": token} if approve else {})}


def redeem(store, c: Connection, cid: str, req: dict) -> bool:
    """一次性凭证：绑定发起人、Agent、工具和参数，用过即失效。"""
    t = db.confirmations
    expire_confirmations(store, c)
    row = c.execute(select(t).where(t.c.id == cid)).first()
    if not row or row.status != "approved" or not secrets.compare_digest(row.token_hash or "", sha256(req["token"])):
        return False
    if any(getattr(row, k) != req[k] for k in ("user_id", "agent_id", "server", "tool", "args_hash")):
        return False
    c.execute(update(t).where(t.c.id == cid).values(status="redeemed", redeemed_at=now_iso(), token_hash=None))
    _confirm_event(store, c, row, "redeemed", "凭证已使用")
    return True


# ---------- 统计 ----------

def overview(c: Connection) -> dict:
    e, since = db.events, (datetime.now(UTC) - timedelta(days=7)).isoformat()
    cp = e.c.event_type == "checkpoint"
    day = func.substr(e.c.ts, 1, 10)
    rows = c.execute(select(day.label("d"), e.c.checkpoint, e.c.decision, e.c.effect, func.count().label("n")).where(cp, e.c.ts >= since)
                     .group_by(day, e.c.checkpoint, e.c.decision, e.c.effect)).all()
    lat = sorted(c.execute(select(e.c.latency_ms).where(cp, e.c.latency_ms.is_not(None), e.c.ts >= since).order_by(e.c.seq.desc()).limit(5000)).scalars())
    count = lambda q: c.execute(q).scalar() or 0  # noqa: E731
    return {
        "series": [dict(r._mapping) for r in rows],
        "latency_p95": round(lat[int(len(lat) * 0.95)], 1) if lat else None,
        "open_alerts": count(select(func.count()).select_from(db.alerts).where(db.alerts.c.status == "open")),
        "pending_changes": count(select(func.count()).select_from(db.changes).where(db.changes.c.status == "pending")),
        "new_assets": count(select(func.count()).select_from(db.discovered).where(db.discovered.c.status == "new")),
        "pending_tools": sum(t["status"] == "pending" for s in db.all_docs(c, db.servers) for t in s["tools"]),
        "apps": [{k: a.get(k) for k in ("id", "name", "template", "on_failure", "status", "upstream_base_url")} for a in db.all_docs(c, db.apps)],
        "last_by_app": {r[0]: r[1] for r in c.execute(select(e.c.app_id, func.max(e.c.ts)).where(cp).group_by(e.c.app_id)) if r[0]},
        "components": [dict(r._mapping) for r in c.execute(select(db.heartbeats))],
    }
