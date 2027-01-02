"""身份与凭据：非人身份盘点（FR-15）、委托吊销（FR-16）、长期凭据治理（FR-20）。

这里只处理引用、指纹和状态。凭据的值只在 credentials.py 里短暂经过内存。
"""
import csv
import hashlib
import io
import json
import time
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.engine import Connection

from ..common import keyed_hash, now_iso
from ..credentials import CredentialError, check_env, parse_ref
from . import db, notify, risk
from .service import SYSTEM, Problem, _confirm_event, admin_event

KINDS = {"api_key": "API key", "pat": "个人访问令牌", "service_password": "服务账号密码", "refresh_token": "refresh token", "other": "其他"}
WARN_DAYS = 14


def _ago(**kw) -> str:
    return (datetime.now(UTC) - timedelta(**kw)).isoformat(timespec="milliseconds")


def scan_key(store) -> str:
    """算指纹用的密钥，由审计密钥派生，可以交给扫描工具。用带密钥的哈希，是因为口令一类的值太短，裸哈希能被穷举。"""
    return keyed_hash(store.hash_key, "aigs-secret-fingerprint")


def fingerprint(key: str, value: str) -> str:
    return keyed_hash(key, value)[:20]


def identity_event(store, c: Connection, action: str, target: str, detail: str, actor: dict = SYSTEM, **kw):
    """身份和凭据的状态日志，进审计链。"""
    store.append_event(c, {
        "id": uuid.uuid4().hex, "ts": now_iso(), "event_type": "identity", "component": "control", "action": action, "target": target, "detail": detail,
        "user_id": actor["id"], "user_name": actor["name"], "decision": "allow", "effect": "passed", **kw})


def notice(store, c: Connection, title: str, target: str, detail: str, level: str = "medium", e: dict | None = None, owner: str = "", not_via: str = ""):
    """提醒负责人处理的事：进审计，在事件里生成一条告警，并按通知设置发给负责人或默认收件人（FR-51）。"""
    e = e or {}
    identity_event(store, c, "notice", target, f"{title}：{detail}", trace_id=e.get("trace_id"), agent_id=e.get("agent_id"), app_id=e.get("app_id"))
    a, key = db.alerts, f"identity|{title}|{target}"[:400]
    r = risk.assess({**e, "rule_id": ""}, None, db.get_doc(c, db.apps, e.get("app_id") or ""))
    common = {"last_ts": now_iso(), "risk": level, "suggestion": "review", "risk_reason": detail, "factors": r["factors"]}
    row = c.execute(select(a.c.id).where(a.c.key == key, a.c.status.in_(["open", "reviewing"]))).first()
    if row:
        c.execute(update(a).where(a.c.id == row.id).values(count=a.c.count + 1, **common))
    else:
        c.execute(insert(a).values(id=uuid.uuid4().hex[:12], key=key, status="open", severity=level, rule_id="", rule_name="", checkpoint=e.get("checkpoint") or "C0", title=title,
                                   app_id=e.get("app_id") or "", agent_id=e.get("agent_id") or target[:128], user_name=e.get("user_name") or "", server="", tool="", mode="", effect="passed",
                                   count=1, first_ts=common["last_ts"], trace_id=e.get("trace_id") or "", event_id="", covered_by="", signature=f"identity|{title}"[:100], **common))
        # 同一件事没处理完之前只通知一次
        notify.owner_notice(store, c, title, target, detail, owner, not_via)


# ---------- 使用情况 ----------

def track(store, c: Connection, batch: list[dict]):
    """从审计事件里更新最近使用时间、来源和每小时次数，顺带检查使用异常。先在内存里合计，再一次写库。"""
    seen: dict[tuple, list] = {}
    where: dict[tuple, list] = {}
    hours: dict[tuple, list] = {}

    def add(box, key, ts, n, e):
        old = box.setdefault(key, [ts, ts, 0, e])
        box[key] = [min(old[0], ts), max(old[1], ts), old[2] + n, e if n else old[3]]
    for e in batch:
        if e.get("event_type") != "checkpoint" or e.get("component") not in ("ai-gateway", "mcp-gateway"):
            continue
        kind, name = ("agent", e.get("agent_id")) if e["component"] == "mcp-gateway" else ("app", e.get("app_id"))
        if not name:
            continue
        name, ts = name[:160], e["ts"]
        # 一次调用会产生多条事件，只在授权（C2）或输入检测（C1）那一条上计次数
        counted = e.get("checkpoint") == ("C2" if kind == "agent" else "C1") and not (kind == "agent" and not e.get("tool"))
        add(seen, (kind, name), ts, int(counted), e)
        if e.get("source"):
            add(where, (kind, name, e["source"][:64]), ts, int(counted), e)
        if counted:
            add(hours, (kind, name, ts[:13]), ts, 1, e)
    row = lambda v: {"first_ts": v[0], "last_ts": v[1], "calls": v[2]}  # noqa: E731
    if seen:
        db.add_many(c, db.activity, ("kind", "id"), [{"kind": k[0], "id": k[1], **row(v)} for k, v in sorted(seen.items())], clear=("noticed",))
    if where:
        db.add_many(c, db.sources, ("kind", "id", "source"), [{"kind": k[0], "id": k[1], "source": k[2], **row(v)} for k, v in sorted(where.items())])
    if hours:
        db.add_many(c, db.usage_hours, ("kind", "id", "hour"), [{"kind": k[0], "id": k[1], "hour": k[2], "calls": v[2]} for k, v in sorted(hours.items())])
        u = db.usage_hours
        now = {(r.kind, r.id, r.hour): r.calls for r in c.execute(select(u).where(u.c.hour.in_({k[2] for k in hours}), u.c.id.in_({k[1] for k in hours})))}
        for (kind, name, hour), v in hours.items():
            if why := _judge(_usual(c, kind, name, hour, store.usual), now[(kind, name, hour)], v[2], hour):
                notice(store, c, why[0], f"{kind}:{name}", why[1], "medium", v[3])


def _usual(c: Connection, kind: str, name: str, hour: str, cache: dict | None = None) -> tuple | None:
    """过去四周的用法：（平时每小时多少次, 哪些时段用过）。历史不满 7 天返回 None。过去的小时不会再变，算一次存着。"""
    if cache is not None and (kind, name, hour) in cache:
        return cache[(kind, name, hour)]
    t = db.usage_hours
    since = (datetime.fromisoformat(hour + ":00:00+00:00") - timedelta(days=28)).isoformat()[:13]
    past = c.execute(select(t.c.hour, t.c.calls).where(t.c.kind == kind, t.c.id == name, t.c.hour >= since, t.c.hour < hour)).all()
    got = None if len({r.hour[:10] for r in past}) < 7 else (sum(r.calls for r in past) / len(past), {int(r.hour[11:13]) for r in past})
    if cache is not None:
        if len(cache) > 20_000:
            cache.clear()
        cache[(kind, name, hour)] = got
    return got


def _judge(usual: tuple | None, now: int, added: int, hour: str) -> tuple[str, str] | None:
    """次数突然变多，或出现在从来不用的时段。刚越过界限的那一批才提醒，同一小时只提醒一次。"""
    if not usual:
        return None
    avg, used = usual
    limit = max(50, int(avg * 5))
    if now - added <= limit < now:
        return "调用频率异常", f"这一小时已调用 {now} 次，平时每小时约 {avg:.0f} 次"
    if now == added and not {(int(hour[11:13]) + d) % 24 for d in (-1, 0, 1)} & used:
        return "在不常见的时段调用", f"过去四周在 UTC {hour[11:13]} 点前后从来没有调用过"
    return None


def unusual(c: Connection, kind: str, name: str, hour: str, added: int = 1) -> tuple[str, str] | None:
    t = db.usage_hours
    now = c.execute(select(t.c.calls).where(t.c.kind == kind, t.c.id == name, t.c.hour == hour)).scalar() or 0
    return _judge(_usual(c, kind, name, hour), now, added, hour)


# ---------- 员工目录（SCIM） ----------

def _ids(u) -> set[str]:
    return {str(x).lower() for x in (u.external_id, u.user_name, *(u.emails or [])) if x}


def disabled_users(c: Connection) -> list[str]:
    rows = c.execute(select(db.users)).all()
    active = set().union(*(_ids(u) for u in rows if u.active)) if rows else set()
    # 离职员工的登录名可能分给了新人，仍在用的标识不算禁用
    return sorted(set().union(*(_ids(u) for u in rows if not u.active)) - active) if rows else []


def _bool(v) -> bool:
    return v if isinstance(v, bool) else str(v).strip().lower() == "true"  # Entra ID 会传字符串 "False"


def scim_out(u) -> dict:
    return {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "id": u.id, "externalId": u.external_id, "userName": u.user_name, "displayName": u.display_name,
            "active": bool(u.active), "emails": [{"value": x} for x in u.emails or []], "meta": {"resourceType": "User", "lastModified": u.updated_at}}


ENTERPRISE = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"


def _fields(body: dict) -> dict:
    """SCIM 字段名不区分大小写；只取用得到的几项。"""
    low = {str(k).lower(): v for k, v in body.items()}
    out = {}
    for src, dst in (("externalid", "external_id"), ("username", "user_name"), ("displayname", "display_name")):
        if src in low:
            out[dst] = str(low[src] or "")[:160]
    if "active" in low:
        out["active"] = _bool(low["active"])
    if isinstance(low.get("emails"), list):
        out["emails"] = [str(x.get("value"))[:200] for x in low["emails"] if isinstance(x, dict) and x.get("value")]
    ext = low.get(ENTERPRISE.lower())
    if isinstance(ext, dict) and "department" in ext:
        out["department"] = str(ext["department"] or "")[:160]
    for k in (f"{ENTERPRISE}:department".lower(), "department"):
        if k in low:
            out["department"] = str(low[k] or "")[:160]
    return out


def scim_save(store, c: Connection, uid: str | None, body: dict):
    t = db.users
    v = _fields(body)
    old = c.execute(select(t).where(t.c.id == uid)).first() if uid else None
    if uid and (not old or old.deleted):
        raise Problem(404, "没有这个用户")
    if not old:
        if not v.get("user_name"):
            raise Problem(400, "缺少 userName")
        dup = c.execute(select(t).where(func.lower(t.c.user_name) == v["user_name"].lower(), t.c.deleted.is_(False))).first()
        if dup:
            raise Problem(409, "userName 已存在")
        uid = uuid.uuid4().hex
        c.execute(insert(t).values(**{"external_id": "", "display_name": "", "department": "", "emails": [], "active": True, **v, "id": uid, "deleted": False, "updated_at": now_iso()}))
    else:
        # 没提到的字段保持原样。尤其是 active：不能因为对方没写，就把禁用的人恢复
        c.execute(update(t).where(t.c.id == uid).values(**v, updated_at=now_iso()))
    new = c.execute(select(t).where(t.c.id == uid)).first()
    _user_changed(store, c, old, new)
    return new


def scim_patch(store, c: Connection, uid: str, body: dict):
    ops = next((v for k, v in body.items() if k.lower() == "operations"), None)
    if not isinstance(ops, list):
        raise Problem(400, "缺少 Operations")
    change: dict = {}
    for op in ops:
        kind, path, value = str(op.get("op", "")).lower(), op.get("path"), op.get("value")
        if kind not in ("add", "replace", "remove"):
            raise Problem(400, f"不支持的操作 {kind}")
        if path:
            # emails[type eq "work"].value 这一类只关心邮箱值
            change |= {"emails": [{"value": value}]} if str(path).lower().startswith("emails[") and value else {str(path): "" if kind == "remove" else value}
        elif isinstance(value, dict):
            change |= value
    return scim_save(store, c, uid, change)


def scim_delete(store, c: Connection, uid: str):
    t = db.users
    old = c.execute(select(t).where(t.c.id == uid, t.c.deleted.is_(False))).first()
    if not old:
        raise Problem(404, "没有这个用户")
    # 留下记录并标为禁用：身份系统删掉账号后，他手里还没过期的令牌也要拒绝
    c.execute(update(t).where(t.c.id == uid).values(active=False, deleted=True, updated_at=now_iso()))
    _user_changed(store, c, old, c.execute(select(t).where(t.c.id == uid)).first())


def _user_changed(store, c: Connection, old, new):
    before, after = bool(old and old.active), bool(new.active)
    if before != after or _ids(new) != (_ids(old) if old else set()):
        store.bump(c)
    name = new.display_name or new.user_name
    if old and before and not after:
        cancelled = _cancel(store, c, _ids(new), "", "员工账号已在身份系统中禁用")
        identity_event(store, c, "user.disabled", new.user_name, f"身份系统通知 {name} 已禁用，撤回其委托" + (f"，取消 {cancelled} 项待确认操作" if cancelled else ""))
        from .claims import hand_over
        hand_over(store, c)
        owned = [a["id"] for a in db.all_docs(c, db.agents) if a["status"] != "retired" and a.get("owner") and owner_state(c, a["owner"]) == "left"]
        for a in owned:
            notice(store, c, "Agent 的负责人已离职", a, f"{a} 的负责人 {name} 已禁用，请指定新的负责人")
    elif old and after and not before:
        identity_event(store, c, "user.enabled", new.user_name, f"身份系统通知 {name} 已恢复")


def owner_check(c: Connection):
    """返回一个查负责人状态的函数，员工目录只读一次。

    ok、missing（没填）、left（负责人是目录里已禁用的员工）。填的是部门名时查不到人，按 ok 算。
    """
    known: dict[str, bool] = {}
    for u in c.execute(select(db.users)).all():
        for k in _ids(u) | {(u.display_name or "").lower()} - {""}:
            known[k] = known.get(k, False) or bool(u.active)
    return lambda owner: "missing" if not (owner or "").strip() else "ok" if known.get(owner.strip().lower(), True) else "left"


def owner_state(c: Connection, owner: str) -> str:
    return owner_check(c)(owner)


# ---------- 吊销 ----------

def _cancel(store, c: Connection, users: set[str], agent: str, why: str) -> int:
    t, n = db.confirmations, 0
    for row in c.execute(select(t).where(t.c.status.in_(["pending", "approved"]))).all():
        if row.user_id.lower() in users or agent and row.agent_id == agent:
            c.execute(update(t).where(t.c.id == row.id).values(status="expired", key_params=None, token_hash=None))
            _confirm_event(store, c, row, "expired", why)
            n += 1
    return n


def _client(c: Connection, agent_id: str) -> str:
    doc = db.get_doc(c, db.agents, agent_id)
    return doc["client_id"] if doc else agent_id


def impact(c: Connection, kind: str, name: str) -> dict:
    """吊销或下线前，先列出会影响什么。"""
    e, t = db.events, db.confirmations
    who = e.c.user_id == name if kind == "user" else e.c.agent_id == name
    rows = c.execute(select(e.c.agent_id, e.c.user_id, e.c.server, func.count(func.distinct(e.c.trace_id)).label("tasks"), func.max(e.c.ts).label("last_ts")).where(
        e.c.event_type == "checkpoint", who, e.c.ts >= _ago(hours=1)).group_by(e.c.agent_id, e.c.user_id, e.c.server).order_by(func.max(e.c.ts).desc()).limit(50)).all()
    tasks = c.execute(select(func.count(func.distinct(e.c.trace_id))).where(e.c.event_type == "checkpoint", who, e.c.ts >= _ago(hours=1))).scalar() or 0
    pending = c.execute(select(func.count()).select_from(t).where(t.c.status.in_(["pending", "approved"]), (t.c.user_id if kind == "user" else t.c.agent_id) == name)).scalar() or 0
    out = {"tasks": tasks, "pending": pending, "recent": [dict(r._mapping) for r in rows], "credentials": []}
    if kind == "agent":
        out["credentials"] = [{k: r[k] for k in ("id", "name", "ref")} for r in _own_credentials(c, name)]
    return out


def revoke(store, c: Connection, kind: str, name: str, actor: dict, reason: str) -> dict:
    if kind == "agent" and not db.get_doc(c, db.agents, name):
        raise Problem(404, "没有这个 Agent")
    key = name.lower() if kind == "user" else _client(c, name)
    t, since = db.revocations, int(time.time())
    values = {"since": since, "ts": now_iso(), "actor_name": actor["name"], "reason": reason}
    if c.execute(update(t).where(t.c.kind == kind, t.c.id == key).values(**values)).rowcount == 0:
        c.execute(insert(t).values(kind=kind, id=key, **values))
    n = _cancel(store, c, {key} if kind == "user" else set(), name if kind == "agent" else "", "授权已被吊销")
    store.bump(c)
    admin_event(store, c, actor, f"{kind}.revoke", name, f"{reason}（吊销此前签发的全部令牌" + (f"，取消 {n} 项待确认操作" if n else "") + "）")
    return {"cancelled": n}


def revocation_state(c: Connection) -> tuple[dict, set[str]]:
    return {(r.kind, r.id): r.since for r in c.execute(select(db.revocations))}, set(disabled_users(c))


def signed_out(c: Connection, user_id: str) -> bool:
    """授权被吊销后还没有重新登录过。IM 里点按钮不带令牌，只能这样判断。"""
    since = c.execute(select(func.max(db.revocations.c.since)).where(db.revocations.c.kind == "user", db.revocations.c.id == user_id.lower())).scalar()
    if since is None:
        return False
    seen = c.execute(select(db.people.c.last_seen).where(db.people.c.id == user_id)).scalar()
    return not seen or int(datetime.fromisoformat(seen).timestamp()) <= since


# ---------- 长期凭据 ----------

def _users_of(c: Connection) -> dict[str, list[dict]]:
    """每个引用被谁用着。"""
    out: dict[str, list[dict]] = {}
    for kind, table in (("server", db.servers), ("app", db.apps)):
        for d in db.all_docs(c, table):
            if d.get("credential_ref"):
                out.setdefault(d["credential_ref"], []).append({"kind": kind, "id": d["id"], "owner": d.get("owner", "")})
    for a in db.all_docs(c, db.agents):
        for server, ref in (a.get("credentials") or {}).items():
            out.setdefault(ref, []).append({"kind": "agent", "id": a["id"], "server": server, "owner": a.get("owner", ""), "retired": a["status"] == "retired"})
    for d in db.all_docs(c, db.im_channels):
        for ref in {d.get(k) for k in ("secret_ref", "token_ref", "key_ref")} - {"", None}:
            out.setdefault(ref, []).append({"kind": "channel", "id": d["id"], "owner": ""})
    return out


def _own_credentials(c: Connection, agent_id: str) -> list[dict]:
    """只有这个 Agent 在用的凭据。别人也在用的不能跟着回收。"""
    used = _users_of(c)
    return [dict(r._mapping) for r in c.execute(select(db.credentials)) if r.ref in used and all(u["kind"] == "agent" and u["id"] == agent_id for u in used[r.ref])]


def check_ref(store, c: Connection, ref: str):
    if not ref:
        return
    try:
        kind, *rest = parse_ref(ref)
        if kind == "env":
            check_env(rest[0], store.tenant)
    except CredentialError as e:
        raise Problem(422, str(e)) from e
    if kind == "vault" and not db.get_doc(c, db.connectors, rest[0]):
        raise Problem(422, f"连接器 {rest[0]} 还没有登记，请先在“身份与令牌”里添加凭据产品")


def adopt(store, c: Connection, ref: str, owner: str, name: str):
    """资产上新写的引用自动进登记库，负责人先按资产的负责人填。"""
    if ref and not c.execute(select(db.credentials.c.id).where(db.credentials.c.ref == ref)).first():
        save_credential(store, c, None, {"ref": ref, "name": name, "owner": owner}, SYSTEM)


FIELDS = ("name", "kind", "owner", "replaceable", "expires_at", "rotate_days")


def save_credential(store, c: Connection, cid: str | None, body: dict, actor: dict) -> str:
    t = db.credentials
    v = {k: body[k] for k in FIELDS if k in body}
    if v.get("kind", "other") not in KINDS:
        raise Problem(422, "凭据类型不正确")
    if v.get("replaceable", "unknown") not in ("yes", "no", "unknown"):
        raise Problem(422, "“能否换成短期令牌”的取值不正确")
    if v.get("rotate_days") is not None and not (isinstance(v["rotate_days"], int) and 1 <= v["rotate_days"] <= 3650):
        raise Problem(422, "轮换周期要填 1 到 3650 天")
    if v.get("expires_at"):
        try:
            d = datetime.fromisoformat(str(v["expires_at"]))
        except ValueError as e:
            raise Problem(422, "到期时间的格式不正确") from e
        v["expires_at"] = (d if d.tzinfo else d.replace(tzinfo=UTC)).astimezone(UTC).isoformat(timespec="seconds")
    if cid:
        if c.execute(update(t).where(t.c.id == cid).values(**v, noticed=None)).rowcount == 0:
            raise Problem(404, "没有这条凭据")
        identity_event(store, c, "credential.save", str(v.get("name") or cid), "修改登记信息：" + "、".join(v), actor)
        return cid
    ref = str(body.get("ref") or "")
    if not ref:
        raise Problem(422, "请填写凭据引用")
    check_ref(store, c, ref)
    if c.execute(select(t.c.id).where(t.c.ref == ref)).first():
        raise Problem(409, "这个引用已经登记过")
    cid = uuid.uuid4().hex[:12]
    c.execute(insert(t).values(**{"name": ref, "kind": "other", "owner": "", "replaceable": "unknown", "rotate_days": 90, **v, "id": cid, "ref": ref, "status": "active", "log": [], "created_at": now_iso()}))
    _log(store, c, cid, "登记", actor)
    return cid


def _log(store, c: Connection, cid: str, text: str, actor: dict = SYSTEM):
    t = db.credentials
    row = c.execute(select(t.c.log, t.c.name).where(t.c.id == cid)).first()
    c.execute(update(t).where(t.c.id == cid).values(log=[{"ts": now_iso(), "actor": actor["name"], "text": text}, *(row.log or [])][:100]))
    identity_event(store, c, "credential.log", row.name or cid, text, actor)


def need_credential(c: Connection, cid: str):
    row = c.execute(select(db.credentials).where(db.credentials.c.id == cid)).first()
    if not row:
        raise Problem(404, "没有这条凭据")
    return row


def due(row) -> tuple[str, str]:
    """到期或该轮换了没有，返回（状态, 说明）。"""
    soon = (datetime.now(UTC) + timedelta(days=WARN_DAYS)).isoformat()
    if row.expires_at and row.expires_at < now_iso():
        return "expired", "已到期"
    if row.expires_at and row.expires_at < soon:
        return "expiring", "快到期"
    since = row.rotated_at or row.created_at
    if row.rotate_days and since and datetime.fromisoformat(since) + timedelta(days=row.rotate_days) < datetime.now(UTC):
        return "rotate", f"超过 {row.rotate_days} 天没有轮换"
    return "", ""


def credential_list(c: Connection) -> list[dict]:
    used = _users_of(c)
    leaked = {r.fingerprint: r.n for r in c.execute(select(db.secrets.c.fingerprint, func.count().label("n")).where(
        db.secrets.c.status == "open", db.secrets.c.present.is_(True)).group_by(db.secrets.c.fingerprint))}
    out = []
    for r in c.execute(select(db.credentials)).all():
        state, text = due(r)
        out.append({**{k: v for k, v in r._mapping.items() if k not in ("noticed", "old_fingerprint", "old_version")}, "used_by": used.get(r.ref, []), "due": state, "due_text": text,
                    "owner_state": owner_state(c, r.owner or ""), "in_vault": r.ref.startswith("vault:"), "leaked": leaked.get(r.fingerprint, 0) if r.fingerprint else 0})
    # 前端 PRD P-07：按剩余有效期和是否在保险箱中排序
    return sorted(out, key=lambda x: (x["status"] == "recycled", {"expired": 0, "rotate": 1, "expiring": 2, "": 3}[x["due"]], x["in_vault"], x["expires_at"] or "9999"))


def record_check(store, c: Connection, cid: str, got, error: str, gone: bool | None):
    """把一次核查的结果写回去。got 为 None 表示没取到值。"""
    t, row = db.credentials, need_credential(c, cid)
    v: dict = {"checked_at": now_iso(), "check_result": "正常" if got else error[:200]}
    if row.status == "recycling":
        if got:
            fp = fingerprint(scan_key(store), got.value)
            # 有旧指纹就只看值变没变：保险箱里改别的字段、把同一个值再写一遍，版本号也会涨
            changed = fp != row.old_fingerprint if row.old_fingerprint else bool(row.old_version and got.version and got.version > row.old_version)
            v["verified"] = "rotated" if changed else "still" if row.old_fingerprint or row.old_version else "unknown"
        else:
            v["verified"] = "gone" if gone else "unknown"
        if v["verified"] != row.verified:
            _log(store, c, cid, {"rotated": "自动核查：凭据产品里已换成新值", "gone": "自动核查：凭据产品里已删除", "still": "自动核查：还是旧值，尚未回收", "unknown": "自动核查：查不到状态，待核实"}[v["verified"]])
    elif got:
        fp = fingerprint(scan_key(store), got.value)
        if row.fingerprint and row.fingerprint != fp:
            v["rotated_at"] = got.created[:19] + "+00:00" if got.created else now_iso()
            v["noticed"] = None
            _log(store, c, cid, "自动核查：已轮换成新值")
        elif not row.rotated_at and got.created:
            v["rotated_at"] = got.created[:19] + "+00:00"
        v |= {"fingerprint": fp, "version": got.version}
    c.execute(update(t).where(t.c.id == cid).values(**v))


def recycle(store, c: Connection, cid: str, actor: dict, reason: str):
    """停用：网关立即不再取用，等客户在凭据产品里轮换或删除。"""
    row = need_credential(c, cid)
    if row.status != "active":
        raise Problem(409, "这条凭据已经停用")
    c.execute(update(db.credentials).where(db.credentials.c.id == cid).values(
        status="recycling", verified=None, old_fingerprint=row.fingerprint, old_version=row.version, noticed=None))
    _log(store, c, cid, f"停用，等待回收：{reason}", actor)
    store.bump(c)


def confirm_recycled(store, c: Connection, cid: str, actor: dict, reuse: bool, note: str):
    """客户手动确认旧值已回收。reuse：同一个引用里已经换成新值，继续使用。"""
    row = need_credential(c, cid)
    if row.status != "recycling":
        raise Problem(409, "只有待回收的凭据需要确认")
    if reuse and row.verified != "rotated":
        raise Problem(409, "还没有核查到新值，不能恢复使用。请先在凭据产品里轮换，再点“立即核查”")
    c.execute(update(db.credentials).where(db.credentials.c.id == cid).values(
        status="active" if reuse else "recycled", old_fingerprint=None, old_version=None, fingerprint=None if reuse else row.fingerprint, rotated_at=now_iso() if reuse else row.rotated_at))
    how = {"rotated": "系统已核实换成新值", "gone": "系统已核实删除", "still": "系统核查时还是旧值", "unknown": "系统查不到状态"}.get(row.verified or "", "系统还没有核查")
    _log(store, c, cid, f"确认旧值已回收（{how}）{'，新值继续使用' if reuse else ''}" + (f"：{note}" if note else ""), actor)
    store.bump(c)


def retire(store, c: Connection, agent_id: str, actor: dict, reason: str) -> dict:
    """Agent 下线：令牌作废，名下凭据进入待回收（FR-54）。"""
    doc = db.get_doc(c, db.agents, agent_id)
    if not doc:
        raise Problem(404, "没有这个 Agent")
    if doc["status"] == "retired":
        raise Problem(409, "这个 Agent 已经下线")
    own = [x for x in _own_credentials(c, agent_id) if x["status"] == "active"]
    revoke(store, c, "agent", agent_id, actor, reason)
    db.put_doc(c, db.agents, agent_id, {**doc, "status": "retired"})
    for x in own:
        recycle(store, c, x["id"], actor, f"{agent_id} 下线")
        notice(store, c, "凭据待回收", x["name"] or x["ref"], f"{agent_id} 已下线，请负责人 {x['owner'] or '（没有负责人）'} 在凭据产品里轮换或删除，再回来确认", "medium", owner=x["owner"] or "")
    store.bump(c)
    admin_event(store, c, actor, "agent.retire", agent_id, f"{reason}（{len(own)} 条凭据待回收）")
    return {"credentials": len(own)}


# ---------- 定时检查 ----------

def sweep(store, c: Connection, orphan_days: int):
    """孤儿身份、到期和该轮换的凭据、长时间没确认回收的凭据，各提醒一次。"""
    # 升级前就写在资产上的引用，也要进登记库
    for ref, users in _users_of(c).items():
        adopt(store, c, ref, users[0]["owner"], ref)
    act = db.activity
    for a in db.all_docs(c, db.agents):
        row = c.execute(select(act).where(act.c.kind == "agent", act.c.id == a["id"])).first()
        if not row:
            # 登记后从没调用过的，从现在开始计时
            c.execute(insert(act).values(kind="agent", id=a["id"], first_ts=now_iso(), last_ts=None, calls=0))
        elif a["status"] != "retired" and not row.noticed and (row.last_ts or row.first_ts) < _ago(days=orphan_days):
            c.execute(update(act).where(act.c.kind == "agent", act.c.id == a["id"]).values(noticed=now_iso()))
            notice(store, c, "孤儿身份", a["id"], f"{a['name']} 已连续 {orphan_days} 天没有调用，请负责人 {a.get('owner') or '（没有负责人）'} 确认是否下线", owner=a.get("owner") or "")
    t = db.credentials
    for r in c.execute(select(t).where(t.c.status != "recycled")).all():
        if r.status == "recycling":
            asked = next((x["ts"] for x in r.log or [] if x["text"].startswith("停用")), "")
            key, title, text = (f"wait:{asked}", "凭据回收超时未确认", "停用超过 3 天还没有确认回收") if asked and asked < _ago(days=3) else ("", "", "")
        else:
            state, text = due(r)
            key, title = (f"{state}:{r.expires_at or r.rotated_at or r.created_at}", "凭据到期或需要轮换") if state else ("", "")
        if key and r.noticed != key:
            c.execute(update(t).where(t.c.id == r.id).values(noticed=key))
            notice(store, c, title, r.name or r.ref, f"{text}，负责人：{r.owner or '没有填'}", "high" if key.startswith("expired") else "medium", owner=r.owner or "")
    c.execute(delete(db.usage_hours).where(db.usage_hours.c.hour < _ago(days=35)[:13]))
    c.execute(delete(db.deliveries).where(db.deliveries.c.created_at < _ago(days=90)))
    c.execute(delete(db.sts_keys).where(db.sts_keys.c.seen_at < _ago(days=7)))


# ---------- 盘点导入 ----------

# Keycloak 自带的管理客户端，不是业务身份
BUILTIN_CLIENTS = {"account", "account-console", "admin-cli", "broker", "realm-management", "security-admin-console"}


def parse_identities(source: str, text: str) -> list[dict]:
    """认得四种导出：Keycloak 客户端、Entra ID 应用或服务主体、AWS IAM 角色，以及带表头 id,name,owner 的 CSV。"""
    text = text.lstrip("\ufeff").strip()
    out = []
    if text[:1] in "[{":
        try:
            data = json.loads(text)
        except ValueError as e:
            raise Problem(422, "文件不是合法的 JSON") from e
        rows = data if isinstance(data, list) else data.get("clients") or data.get("value") or data.get("Roles") or []
        for r in rows if isinstance(rows, list) else []:
            if not isinstance(r, dict):
                continue
            if r.get("clientId"):
                if r["clientId"] not in BUILTIN_CLIENTS:
                    out.append({"id": r["clientId"], "name": r.get("name") or "", "note": "开启了服务账号" if r.get("serviceAccountsEnabled") else "没有开启服务账号，可能只是登录用的应用"})
            elif r.get("appId"):
                out.append({"id": r["appId"], "name": r.get("displayName") or "", "note": r.get("servicePrincipalType") or "应用注册"})
            elif r.get("Arn"):
                used = (r.get("RoleLastUsed") or {}).get("LastUsedDate")
                out.append({"id": r["Arn"], "name": r.get("RoleName") or "", "note": f"最近使用 {str(used)[:10]}" if used else "云 IAM 角色"})
    else:
        for r in csv.DictReader(io.StringIO(text)):
            low = {(k or "").strip().lower(): (v or "").strip() for k, v in r.items() if isinstance(v, str)}
            if low.get("id"):
                out.append({"id": low["id"], "name": low.get("name", ""), "note": f"负责人 {low['owner']}" if low.get("owner") else ""})
    if not out:
        raise Problem(422, "没有认出任何身份。支持 Keycloak、Entra ID、AWS IAM 的 JSON 导出，或带表头 id,name,owner 的 CSV")
    return out


def discover(c: Connection, kind: str, name: str, source: str, detail: str) -> bool:
    """放进待登记清单；已登记或已忽略的不重复提示。返回是不是新发现。"""
    d, key, ts = db.discovered, f"{kind}:{name}"[:200], now_iso()
    if c.execute(update(d).where(d.c.key == key).values(last_ts=ts, detail=detail)).rowcount:
        return False
    known = any(a["client_id"] == name for a in db.all_docs(c, db.agents)) if kind == "agent" else db.get_doc(c, db.servers, name)
    c.execute(insert(d).values(key=key, kind=kind, name=name[:160], source=source, status="registered" if known else "new", count=1, first_ts=ts, last_ts=ts, detail=detail))
    return not known


def import_identities(store, c: Connection, source: str, text: str, actor: dict) -> dict:
    label = {"idp": "身份平台", "cloud": "云 IAM"}.get(source)
    if not label:
        raise Problem(422, "来源只能是身份平台或云 IAM")
    rows = parse_identities(source, text)[:5000]
    new = sum(discover(c, "agent", str(r["id"])[:160], label, "，".join(x for x in (r["name"], r["note"]) if x)) for r in rows)
    admin_event(store, c, actor, "identity.import", label, f"导入 {len(rows)} 个身份，新发现 {new} 个")
    return {"total": len(rows), "new": new}


def import_scan(store, c: Connection, report: dict, actor: dict) -> dict:
    """导入扫描报告。这次没再出现的旧记录标为"已不在原处"，方便核对处置结果。"""
    t, ts, source = db.secrets, now_iso(), report["source"]
    c.execute(update(t).where(t.c.source == source).values(present=False))
    new = 0
    for f in report["secrets"]:
        sid = hashlib.sha256("|".join((f["fingerprint"], source, f["path"])).encode()).hexdigest()[:32]
        if c.execute(update(t).where(t.c.id == sid).values(present=True, last_seen=ts, line=f["line"])).rowcount == 0:
            c.execute(insert(t).values(id=sid, **f, source=source, owner="", status="open", note="", present=True, first_seen=ts, last_seen=ts))
            new += 1
        else:
            # 说是处理过了，结果又出现，重新打开
            c.execute(update(t).where(t.c.id == sid, t.c.status.in_(["moved", "rotated"])).values(status="open"))
    servers = sum(discover(c, "mcp_server", s["name"], "配置文件", f"{source} {s['path']}：{s['target']}" + ("，配置里有明文密钥" if s["plain_secret"] else "")) for s in report["mcp_servers"])
    admin_event(store, c, actor, "secrets.import", source, f"导入扫描报告：{len(report['secrets'])} 处明文密钥，新增 {new} 处；新发现 {servers} 个 MCP 服务")
    if new:
        notice(store, c, "发现明文密钥", source, f"扫描 {source} 新发现 {new} 处明文密钥，请登记负责人并收进凭据产品", "high")
    return {"secrets": len(report["secrets"]), "new": new, "mcp_servers": servers}


def secret_list(c: Connection) -> list[dict]:
    known = {r.fingerprint: {"id": r.id, "name": r.name} for r in c.execute(select(db.credentials)) if r.fingerprint}
    t = db.secrets
    return [{**dict(r._mapping), "credential": known.get(r.fingerprint)} for r in c.execute(select(t).order_by(t.c.status != "open", t.c.last_seen.desc()).limit(2000))]


DISPOSE = {"moved": "已收进凭据产品", "rotated": "已轮换，旧值作废", "false_positive": "误报"}


def handle_secret(store, c: Connection, sid: str, body: dict, actor: dict):
    t = db.secrets
    row = c.execute(select(t).where(t.c.id == sid)).first()
    if not row:
        raise Problem(404, "没有这条记录")
    v: dict = {"owner": str(body["owner"]).strip()[:128]} if "owner" in body else {}
    if status := body.get("status"):
        if status not in (*DISPOSE, "open"):
            raise Problem(422, "处置方式不正确")
        if len(str(body.get("note") or "").strip()) < 2:
            raise Problem(422, "请填写处置说明")
        if status in ("moved", "rotated") and not (v.get("owner") or row.owner):
            raise Problem(409, "先填负责人，再标处置结果")
        v |= {"status": status, "note": str(body["note"]).strip()[:500], "handled_by": actor["name"], "handled_at": now_iso()}
    if not v:
        raise Problem(422, "没有要改的内容")
    c.execute(update(t).where(t.c.id == sid).values(**v))
    what = f"{DISPOSE.get(v.get('status', ''), '重新打开')}：{v['note']}" if "status" in v else f"负责人改为 {v['owner']}"
    identity_event(store, c, "secret.handle", f"{row.source} {row.path}", what, actor)


# ---------- 页面数据 ----------

def agents_view(c: Connection, orphan_days: int) -> list[dict]:
    act = {r.id: r for r in c.execute(select(db.activity).where(db.activity.c.kind == "agent"))}
    src: dict[str, list[dict]] = {}
    for r in c.execute(select(db.sources).where(db.sources.c.kind == "agent").order_by(db.sources.c.last_ts.desc())):
        src.setdefault(r.id, []).append({"source": r.source, "last_ts": r.last_ts, "calls": r.calls})
    revs = {r.id: r.ts for r in c.execute(select(db.revocations).where(db.revocations.c.kind == "agent"))}
    out = []
    for a in db.all_docs(c, db.agents):
        x = act.get(a["id"])
        idle = bool(x) and (x.last_ts or x.first_ts) < _ago(days=orphan_days)
        out.append({**a, "last_ts": x.last_ts if x else None, "calls": x.calls if x else 0, "sources": src.get(a["id"], [])[:20], "orphan": idle and a["status"] != "retired",
                    "owner_state": owner_state(c, a.get("owner") or ""), "revoked_at": revs.get(a["client_id"])})
    return out


def delegations(c: Connection) -> list[dict]:
    """近 7 天员工通过哪些 Agent 做过事，加上目录里的在职状态。"""
    d = db.user_daily
    rows = c.execute(select(d.c.user_id, d.c.agent_id, func.max(d.c.user_name).label("name"), func.sum(d.c.calls).label("calls"), func.max(d.c.last_ts).label("last_ts")).where(
        d.c.day >= _ago(days=6)[:10]).group_by(d.c.user_id, d.c.agent_id)).all()
    revs = {r.id: r.ts for r in c.execute(select(db.revocations).where(db.revocations.c.kind == "user"))}
    users = {k: u for u in c.execute(select(db.users)).all() for k in _ids(u)}
    out: dict[str, dict] = {}
    for r in rows:
        u = users.get(r.user_id.lower())
        x = out.setdefault(r.user_id, {"user_id": r.user_id, "name": r.name or r.user_id, "agents": [], "calls": 0, "last_ts": "", "revoked_at": revs.get(r.user_id.lower()),
                                       "directory": "" if not u else "active" if u.active else "disabled"})
        x["agents"].append(r.agent_id)
        x["calls"] += int(r.calls)
        x["last_ts"] = max(x["last_ts"], r.last_ts)
    return sorted(out.values(), key=lambda x: x["last_ts"], reverse=True)


def todo(c: Connection) -> int:
    """要人处理的：待回收的凭据，加上还没处置的明文密钥。"""
    n = lambda t, v: c.execute(select(func.count()).select_from(t).where(t.c.status == v)).scalar() or 0  # noqa: E731
    return n(db.credentials, "recycling") + n(db.secrets, "open")


def app_tiers(c: Connection) -> dict[str, dict]:
    """每个应用当前的接入档位：看它的 Agent 能用的服务各在哪一档（架构 §11）。"""
    tier = {s["id"]: s.get("token_tier", "annotated") for s in db.all_docs(c, db.servers)}
    out: dict[str, dict] = {}
    for a in db.all_docs(c, db.agents):
        if a["status"] == "active":
            for s in a["allowed_servers"]:
                if s in tier:
                    out.setdefault(a["app_id"], {})[s] = tier[s]
    return {k: {t: sum(x == t for x in v.values()) for t in ("observe", "annotated", "exchange")} for k, v in out.items()}
