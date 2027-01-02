"""控制面业务逻辑：规则版本、测试与审批、告警、资产登记、操作确认。"""
import json
import os
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, func, insert, select, update
from sqlalchemy.engine import Connection

from ..common import now_iso, sha256
from ..policy.fingerprint import FP_VERSION, fingerprint, same_tool
from ..policy.models import Agent, App, Bundle, Connector, Partner, Revocation, Rule, Server, Tool
from . import db, notify, risk
from .presets import BUILTIN, CONTENT

CONFIRM_MINUTES = 5
MAX_SHADOW = 10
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
        if not c.execute(select(db.rules.c.id).limit(1)).first():
            # 新装的从“只观察”开始；从旧版本升级来的规则已经在拦，不能升级完就不拦了
            db.put_doc(c, db.settings, "rollout", {"stage": "observe", "apps": [], "since": now_iso()})
        for r in BUILTIN + CONTENT:
            if not c.execute(select(db.rules.c.id).where(db.rules.c.id == r.id)).first():
                add_version(store, c, r, SYSTEM, "厂商预置", "初始预置", activate_as="preset", approved_by="出厂配置")


# ---------- 规则 ----------

def activate(store, c: Connection, rule_id: str, version: int | None, actor: dict, kind: str, reason: str, batch: str = ""):
    """切换生效指针并打标。版本内容从不修改。version 为空表示撤下这条规则。"""
    cur = c.execute(select(db.rules.c.active_version).where(db.rules.c.id == rule_id)).scalar()
    c.execute(update(db.rules).where(db.rules.c.id == rule_id).values(active_version=version))
    ts = now_iso()
    if version is not None:
        v = db.rule_versions
        c.execute(update(v).where(v.c.rule_id == rule_id, v.c.version == version, v.c.activated_at.is_(None)).values(activated_at=ts))
        c.execute(update(v).where(v.c.rule_id == rule_id, v.c.version == version).values(stage="live"))
    c.execute(insert(db.activations).values(
        rule_id=rule_id, version=version, previous=cur, ts=ts, kind=kind, actor=actor["id"], actor_name=actor["name"], reason=reason, batch=batch or None))
    if kind != "preset":
        from . import redteam
        redteam.queue(store, c, None, f"规则 {rule_id} 变了")
    store.bump(c)


def add_version(store, c: Connection, rule: Rule, actor: dict, source: str, reason: str, activate_as: str = "", approved_by="") -> int:
    row = c.execute(select(db.rules).where(db.rules.c.id == rule.id)).first()
    version = (row.latest_version if row else 0) + 1
    ts = now_iso()
    if row:
        c.execute(update(db.rules).where(db.rules.c.id == rule.id).values(latest_version=version))
    else:
        c.execute(insert(db.rules).values(id=rule.id, active_version=None, latest_version=version, created_at=ts))
    c.execute(insert(db.rule_versions).values(
        rule_id=rule.id, version=version, doc=rule.model_dump(exclude={"version"}), source=source, previous=row.active_version if row else None, author=actor["id"],
        author_name=actor["name"], reason=reason, created_at=ts, approved_by=approved_by or None, stage="draft"))
    if activate_as:
        activate(store, c, rule.id, version, actor, activate_as, reason)
    return version


def get_version(c: Connection, rule_id: str, version: int | None):
    if version is None:
        return None
    return c.execute(select(db.rule_versions).where(db.rule_versions.c.rule_id == rule_id, db.rule_versions.c.version == version)).first()


def need_version(c: Connection, rule_id: str, version: int | None):
    v = get_version(c, rule_id, version)
    if not v:
        raise Problem(404, "没有这个版本")
    return v


def active_rules(c: Connection) -> list[Rule]:
    v = db.rule_versions
    q = select(v.c.doc, v.c.version).join(db.rules, (db.rules.c.id == v.c.rule_id) & (db.rules.c.active_version == v.c.version)).order_by(v.c.rule_id)
    return [Rule(**{**r.doc, "version": r.version}) for r in c.execute(q)]


def conflicts(c: Connection, rule: Rule) -> list[str]:
    """保存和回退前的重叠检查，只提示不阻止（FR-31、FR-50）。"""
    out = []
    for r in active_rules(c):
        if r.id == rule.id or r.checkpoint != rule.checkpoint or r.kind != rule.kind or not r.enabled:
            continue

        def overlap(a, b):
            return not a or not b or bool(set(a) & set(b))
        if not all(overlap(getattr(r.scope, f), getattr(rule.scope, f)) for f in ("apps", "agents", "servers", "tools", "destinations")):
            continue
        if rule.kind == "tool_grant":
            out.append(f"与「{r.name}」授权了同一工具：两条都在阻断时，任一规则放行即放行")
        elif rule.kind == "content" and set(r.categories) & set(rule.categories) and r.action != rule.action:
            out.append(f"与「{r.name}」类别重叠但处置不同：同时命中时取更严的一条")
    return out


def _close_open_versions(store, c: Connection, rule_id: str):
    """同一条规则同时只有一个版本在走流程。"""
    v = db.rule_versions
    if c.execute(update(v).where(v.c.rule_id == rule_id, v.c.stage.in_(["draft", "tested", "shadow", "submitted"])).values(stage="superseded")).rowcount:
        store.bump(c)
    c.execute(update(db.changes).where(db.changes.c.rule_id == rule_id, db.changes.c.status == "pending").values(status="superseded", decided_at=now_iso()))


def propose(store, c: Connection, rule: Rule, actor: dict, reason: str, source: str = "人工编写") -> dict:
    """保存为草稿。草稿要依次通过沙箱测试、影子运行和审批才会生效（FR-48）。"""
    existing = c.execute(select(db.rules).where(db.rules.c.id == rule.id)).first()
    if rule.kind == "builtin":
        current = get_version(c, rule.id, existing.active_version or existing.latest_version) if existing else None
        if not current:
            raise Problem(400, "内置规则不能新建")
        # 内置规则只允许改模式、覆盖范围、启用状态和等级
        rule = Rule(**{**current.doc, **rule.model_dump(include={"mode", "overrides", "enabled", "severity"})})
    elif existing and get_version(c, rule.id, existing.latest_version).doc["kind"] != rule.kind:
        raise Problem(400, "不能改变规则类型，请新建一条")
    _close_open_versions(store, c, rule.id)
    version = add_version(store, c, rule, actor, source, reason)
    admin_event(store, c, actor, "rule.draft", rule.id, f"保存草稿，版本 {version}（{source}）：{reason}")
    return {"rule_id": rule.id, "version": version, "stage": "draft", "conflicts": conflicts(c, rule)}


def _stage(c: Connection, rule_id: str, version: int, allowed: dict[str, str]):
    v = need_version(c, rule_id, version)
    if v.stage not in allowed:
        now = {"draft": "还没有通过沙箱测试", "tested": "还没有开始影子运行", "shadow": "正在影子运行", "submitted": "已经提交审批", "live": "已经生效过", "rejected": "已被驳回，请改出新版本",
               "superseded": "已被更新的版本替代"}[v.stage]
        raise Problem(409, f"这个版本{now}，现在不能做这一步")
    return v


def set_stage(c: Connection, rule_id: str, version: int, **values):
    v = db.rule_versions
    c.execute(update(v).where(v.c.rule_id == rule_id, v.c.version == version).values(**values))


def start_shadow(store, c: Connection, rule_id: str, version: int, actor: dict):
    _stage(c, rule_id, version, {"tested": ""})
    if (c.execute(select(func.count()).select_from(db.rule_versions).where(db.rule_versions.c.stage.in_(["shadow", "submitted"]))).scalar() or 0) >= MAX_SHADOW:
        raise Problem(409, f"最多同时影子运行 {MAX_SHADOW} 条规则，请先结束其中一条")
    set_stage(c, rule_id, version, stage="shadow", shadow_from=now_iso())
    store.bump(c)
    admin_event(store, c, actor, "rule.shadow", rule_id, f"版本 {version} 开始影子运行")


def withdraw(store, c: Connection, rule_id: str, version: int, actor: dict, reason: str):
    _stage(c, rule_id, version, {"draft": "", "tested": "", "shadow": "", "submitted": ""})
    _close_open_versions(store, c, rule_id)
    admin_event(store, c, actor, "rule.withdraw", rule_id, f"放弃版本 {version}：{reason}")


def submit(store, c: Connection, rule_id: str, version: int, actor: dict, reason: str) -> str:
    v = _stage(c, rule_id, version, {"shadow": ""})
    _passed(c, v)
    cid = uuid.uuid4().hex[:12]
    c.execute(insert(db.changes).values(
        id=cid, rule_id=rule_id, version=version, status="pending", author=actor["id"], author_name=actor["name"], reason=reason, created_at=now_iso()))
    set_stage(c, rule_id, version, stage="submitted")
    admin_event(store, c, actor, "rule.submit", rule_id, f"提交审批，版本 {version}：{reason}", change_id=cid)
    notify.start(store, c, cid, rule_id, _change_facts(c, v, actor, reason), {actor["id"], v.author})
    return cid


def _change_facts(c: Connection, v, actor: dict, reason: str) -> list[list[str]]:
    """审批卡片和邮件上的内容：发起人、对象、改了什么、理由、测试依据。"""
    mode = {"observe": "观察", "alert": "告警", "block": "阻断"}
    old, new = get_version(c, v.rule_id, v.previous), v.doc
    change = f"新规则，{mode[new['mode']]}模式" if not old else f"{mode[old.doc['mode']]} → {mode[new['mode']]}" if old.doc["mode"] != new["mode"] else f"内容有修改，仍是{mode[new['mode']]}模式"
    rep = c.execute(select(db.reports.c.doc).where(db.reports.c.id == v.report_id)).scalar() or {}
    sh = shadow_stats(c, v.rule_id, v.version)["total"]
    tested = f"样本 {len(rep.get('rows') or [])} 条" + (f"，误拦 {rep['false_rate']:.0%}" if rep.get("false_rate") is not None else "")
    return [["发起人", actor["name"]], ["规则", f"{new['name']}（版本 {v.version}）"], ["变化", change], ["沙箱测试", tested],
            ["影子运行", f"看过 {sh['evaluated']} 次，会拦 {sh['stop'] + sh['confirm']} 次" + (f"。{short}" if (short := shadow_short(c, v)) else "")], ["理由", reason]]


def timeout_change(store, c: Connection, change_id: str):
    """全部审批人超时：按驳回处理，要改出新版本再提交。"""
    ch = c.execute(select(db.changes).where(db.changes.c.id == change_id)).first()
    c.execute(update(db.changes).where(db.changes.c.id == change_id).values(status="timeout", decided_name="系统", decided_at=now_iso(), comment="超时无人处理，按驳回处理"))
    if ch.kind:
        from . import requests
        return requests.HANDLERS[ch.kind].refused(store, c, ch, {"id": "system", "name": "系统"}, "超时无人处理")
    set_stage(c, ch.rule_id, ch.version, stage="rejected")
    store.bump(c)


def _passed(c: Connection, v):
    status = c.execute(select(db.reports.c.status).where(db.reports.c.id == v.report_id, db.reports.c.version == v.version)).scalar()
    if status != "passed":
        raise Problem(409, "这个版本没有通过沙箱测试，不能生效")


def chain(c: Connection, change_id: str) -> set[str] | None:
    """走 IM 审批的单子，只有审批链上的人能处理，在控制台里点也一样。没有走 IM，或链上没有人能收到，返回 None：流程审批人都能处理。"""
    from .access import modules
    row = c.execute(select(db.approvals.c.route, db.approvals.c.level).where(db.approvals.c.id == change_id)).first()
    if not row or row.level >= len(row.route["levels"]) or not modules(c)["im"]:
        return None
    return {lv["user_id"] for lv in row.route["levels"]}


def decide(store, c: Connection, change_id: str, approve: bool, actor: dict, comment: str, **via):
    """via：从 IM 来的决定，存档通道、IM 账号、审批单号和验签结果。"""
    ch = c.execute(select(db.changes).where(db.changes.c.id == change_id)).first()
    if not ch:
        raise Problem(404, "没有这张审批单")
    if ch.status != "pending":
        raise Problem(409, "这张审批单已经处理过")
    if ch.kind:
        from . import requests
        return requests.decide(store, c, ch, approve, actor, comment, **via)
    v = need_version(c, ch.rule_id, ch.version)
    if actor["id"] in (ch.author, v.author):
        raise Problem(403, "修改人和提交人不能审批自己的变更")
    who = chain(c, change_id)
    if who is not None and actor["id"] not in who:
        raise Problem(403, "这张审批单走 IM 审批，只有审批链上的人能处理")
    status = "approved" if approve else "rejected"
    if approve:
        _passed(c, v)
    c.execute(update(db.changes).where(db.changes.c.id == change_id).values(
        status=status, decided_by=actor["id"], decided_name=actor["name"], decided_at=now_iso(), comment=comment))
    if approve:
        set_stage(c, ch.rule_id, ch.version, approved_by=actor["name"])
        activate(store, c, ch.rule_id, ch.version, actor, "approve", comment or ch.reason)
    else:
        set_stage(c, ch.rule_id, ch.version, stage="rejected")
        store.bump(c)
    admin_event(store, c, actor, f"change.{status}", ch.rule_id, f"版本 {ch.version} {'通过' if approve else '驳回'}：{comment}", change_id=change_id, **via)


def to_observe(store, c: Connection, rule_id: str, actor: dict, reason: str) -> bool:
    """一键退回观察：立即生效，不走测试和审批，事后留痕。"""
    row = c.execute(select(db.rules).where(db.rules.c.id == rule_id)).first()
    cur = get_version(c, rule_id, row.active_version) if row else None
    if not cur:
        raise Problem(404, "没有这条规则，或它还没有生效")
    if cur.doc["mode"] == "observe" and not cur.doc["overrides"]:
        return False
    v = add_version(store, c, Rule(**{**cur.doc, "mode": "observe", "overrides": []}), actor, "一键退回观察", reason, activate_as="observe", approved_by="免审批")
    admin_event(store, c, actor, "rule.observe", rule_id, f"退回观察模式（版本 {v}）：{reason}")
    return True


def rollback(store, c: Connection, rule_id: str, version: int | None, actor: dict, reason: str, batch: str = ""):
    """只切换生效指针。只能回到曾经生效过的版本；version 为空表示撤下一条新加的规则（FR-50）。"""
    row = c.execute(select(db.rules).where(db.rules.c.id == rule_id)).first()
    if not row:
        raise Problem(404, "没有这条规则")
    if row.active_version == version:
        raise Problem(409, "这个版本正在生效" if version else "这条规则没有在生效")
    if version is None:
        if get_version(c, rule_id, row.latest_version).doc["kind"] == "builtin":
            raise Problem(409, "内置规则不能撤下，只能改模式或停用")
    elif not need_version(c, rule_id, version).activated_at:
        raise Problem(409, "这个版本从未生效过，不能回退到它")
    activate(store, c, rule_id, version, actor, "rollback", reason, batch)
    admin_event(store, c, actor, "rule.rollback", rule_id, f"从版本 {row.active_version or '无'} 回退到 {version or '撤下'}：{reason}", batch=batch)


def rollback_impact(c: Connection, rule_id: str, version: int | None) -> dict:
    """回退前检查：会撤销哪些拦截、牵连哪些规则和工具。"""
    row = c.execute(select(db.rules).where(db.rules.c.id == rule_id)).first()
    if not row:
        raise Problem(404, "没有这条规则")
    cur, target = get_version(c, rule_id, row.active_version), get_version(c, rule_id, version)
    since = (datetime.now(UTC) - timedelta(days=7)).isoformat()
    stopped = c.execute(select(func.count()).select_from(db.rule_hits).where(db.rule_hits.c.rule_id == rule_id, db.rule_hits.c.enforced, db.rule_hits.c.ts >= since)).scalar() or 0
    strength = lambda v: 0 if v is None or not v.doc["enabled"] else max(["observe", "alert", "block"].index(m) for m in [v.doc["mode"], *[o["mode"] for o in v.doc["overrides"]]])  # noqa: E731
    lines = []
    withdrawn_grant = target is None and cur is not None and cur.doc["kind"] == "tool_grant"
    if strength(target) < 2 <= strength(cur) and not withdrawn_grant:
        lines.append(f"回退后这条规则不再拦截，近 7 天它拦截过 {stopped} 次")
    elif strength(target) == 2 > strength(cur):
        lines.append("回退后这条规则会重新开始拦截")
    if withdrawn_grant:
        lines.append("撤下授权后，相关工具调用会落到“默认拒绝”")
    if target:
        rule = Rule(**target.doc)
        lines += conflicts(c, rule)
        servers = {s["id"]: s for s in db.all_docs(c, db.servers)}
        for ref in rule.scope.tools:
            sid, _, name = ref.partition("/")
            tool = next((t for t in servers.get(sid, {}).get("tools", []) if t["name"] == name), None)
            if not tool:
                lines.append(f"规则引用的工具 {ref} 现在没有登记")
            elif tool["status"] != "approved" or servers[sid]["status"] != "approved":
                lines.append(f"规则引用的工具 {ref} 现在不是“已通过”状态，调用仍会被准入检查拦下")
    return {"from": row.active_version, "to": version, "impact": lines}


def revoke_plan(c: Connection, start: str, end: str) -> list[dict]:
    """某段时间内改过的规则，以及各自在这段时间之前生效的版本。"""
    a = db.activations
    out = []
    # 出厂预置不算改动：撤回最多退到出厂版本，不会把预置规则撤掉
    within = (a.c.ts >= start, a.c.ts < end, a.c.kind != "preset")
    for rid in c.execute(select(a.c.rule_id).where(*within).distinct().order_by(a.c.rule_id)).scalars().all():
        n = c.execute(select(func.count()).select_from(a).where(a.c.rule_id == rid, *within)).scalar()
        before = c.execute(select(a.c.version).where(a.c.rule_id == rid, (a.c.ts < start) | (a.c.kind == "preset")).order_by(a.c.n.desc()).limit(1)).scalar()
        row = c.execute(select(db.rules).where(db.rules.c.id == rid)).first()
        latest = get_version(c, rid, row.latest_version)
        item = {"rule_id": rid, "name": latest.doc["name"], "changes": n, **rollback_impact(c, rid, before)}
        if row.active_version == before:
            item["skip"] = "现在生效的就是这段时间之前的版本"
        elif c.execute(select(a.c.n).where(a.c.rule_id == rid, a.c.ts >= end).limit(1)).first():
            # 直接撤会连后来的改动一起撤掉
            item["skip"] = "这段时间之后又改过，请到规则详情里单独回退"
        out.append(item)
    return out


# ---------- 沙箱测试 ----------

def sandbox_assets(c: Connection) -> dict:
    """送进沙箱的资产结构。凭据引用、服务地址和应用 key 一律去掉。"""
    strip = lambda d, *keys: {k: x for k, x in d.items() if k not in keys}  # noqa: E731
    return {"apps": [strip(a, "credential_ref", "key_hash", "upstream_base_url") for a in db.all_docs(c, db.apps)],
            "servers": [{**strip(_public(s), "credential_ref"), "upstream_url": "http://sandbox.invalid"} for s in db.all_docs(c, db.servers)]}


def sandbox_job(c: Connection, rule_id: str, version: int, waive: list[dict]) -> dict:
    """送进沙箱的材料：规则、资产结构和样本。"""
    v = need_version(c, rule_id, version)
    return {
        "rule": {**v.doc, "version": version}, "waive": waive, **sandbox_assets(c),
        "samples": [{"id": x.id, "name": x.name, "group": "custom", "expect": x.expect, "input": x.input} for x in c.execute(select(db.samples).where(db.samples.c.rule_id == rule_id))],
    }


def _verdicts(doc: dict) -> dict:
    return {r["id"]: r["got"] for r in doc["rows"]}


def save_report(store, c: Connection, rule_id: str, version: int, result: dict, actor: dict, purpose: str, waive: list[dict], rerun_of: str = "") -> str:
    rid = uuid.uuid4().hex[:12]
    consistent = None
    if rerun_of:
        old = c.execute(select(db.reports).where(db.reports.c.id == rerun_of)).first()
        consistent = bool(old) and _verdicts(old.doc) == _verdicts(result)
    c.execute(insert(db.reports).values(
        id=rid, rule_id=rule_id, version=version, status=result["status"], started_at=result["started_at"], destroyed_at=result["destroyed_at"], actor_name=actor["name"],
        rerun_of=rerun_of or None, consistent=consistent, purpose=purpose, doc={**result, "waive": waive}))
    admin_event(store, c, actor, "sandbox.run", rule_id, f"版本 {version} 沙箱测试{'通过' if result['status'] == 'passed' else '未通过'}，沙箱启动 {result['started_at']}，销毁 {result['destroyed_at']}"
                + (f"，豁免 {len(waive)} 条" if waive else ""), report_id=rid)
    if purpose == "gate":
        v = need_version(c, rule_id, version)
        if v.stage in ("draft", "tested"):
            set_stage(c, rule_id, version, report_id=rid, stage="tested" if result["status"] == "passed" else "draft")
        elif v.stage in ("shadow", "submitted") and result["status"] != "passed":
            # 影子运行期间重跑没通过，退回草稿
            _close_open_versions(store, c, rule_id)
            set_stage(c, rule_id, version, report_id=rid, stage="draft")
        elif v.stage in ("shadow", "submitted"):
            set_stage(c, rule_id, version, report_id=rid)
    return rid


def shadow_stats(c: Connection, rule_id: str, version: int) -> dict:
    t, r = db.shadow_counts, db.shadow_records
    keys = ("evaluated", "hits", "stop", "confirm", "new_stop", "new_pass", "skipped")
    rows = [dict(x._mapping) for x in c.execute(select(t.c.day, t.c.app_id, *(func.sum(t.c[k]).label(k) for k in keys)).where(
        t.c.rule_id == rule_id, t.c.version == version).group_by(t.c.day, t.c.app_id).order_by(t.c.day, t.c.app_id))]
    return {
        "since": (v := need_version(c, rule_id, version)).shadow_from, "short": shadow_short(c, v), "total": {k: sum(x[k] for x in rows) for k in keys}, "rows": rows,
        "records": [dict(x._mapping) for x in c.execute(select(r).where(r.c.rule_id == rule_id, r.c.version == version).order_by(r.c.ts.desc()).limit(50))]}


def shadow_short(c: Connection, v) -> str:
    """影子运行的数据够不够下结论。只提示，不拦：流量很少的工具可能永远到不了这个量，由审批人判断。"""
    t, want, days = db.shadow_counts, int(os.environ.get("AIGS_SHADOW_MIN_REQUESTS", "500")), int(os.environ.get("AIGS_SHADOW_MIN_DAYS", "3"))
    if not v.shadow_from:
        return ""
    seen = c.execute(select(func.coalesce(func.sum(t.c.evaluated), 0)).where(t.c.rule_id == v.rule_id, t.c.version == v.version)).scalar()
    ran = (datetime.now(UTC) - datetime.fromisoformat(v.shadow_from)).total_seconds() / 86400
    short = [x for x in (f"只看过 {seen} 次请求（建议至少 {want} 次）" if seen < want else "", f"只跑了 {ran:.1f} 天（建议至少 {days} 天）" if ran < days else "") if x]
    return "影子运行的数据偏少：" + "，".join(short) if short else ""


# ---------- 下发 ----------

def bundle(store, c: Connection) -> Bundle:
    from . import appeals, dlp, nhi, outside, rollout
    from .tenants import info
    config = dlp.current(c)
    return Bundle(
        rollout=rollout.current(c), exemptions=appeals.live(c), dlp=config.model_dump(include={"items", "window", "overlap"}) | {"items": [i.model_dump() for i in config.items if i.enabled]} if config else None,
        tenant=info(c), partners=[Partner(**{k: v for k, v in x.items() if k in Partner.model_fields}) for x in db.all_docs(c, db.partners)], languages=outside.languages(c), files=outside.files(c), blocked_tasks=db.get_doc(c, db.settings, "blocked_tasks") or {},
        revision=int(store.get_kv(c, "revision", "0")), generated_at=now_iso(), apps=[App(**x) for x in db.all_docs(c, db.apps)],
        agents=[Agent(**x) for x in db.all_docs(c, db.agents)], servers=[Server(**_public(x)) for x in db.all_docs(c, db.servers)], rules=active_rules(c) + (config.rules() if config else []),
        connectors=[Connector(**x) for x in db.all_docs(c, db.connectors)],
        blocked_refs=list(c.execute(select(db.credentials.c.ref).where(db.credentials.c.status != "active")).scalars()),
        revocations=[Revocation(kind=r.kind, id=r.id, since=r.since) for r in c.execute(select(db.revocations))],
        disabled_users=nhi.disabled_users(c), sts_keys=[*c.execute(select(db.signing_keys.c.jwk)).scalars(), *c.execute(select(db.sts_keys.c.jwk)).scalars()],
        shadow=[Rule(**{**v.doc, "version": v.version}) for v in c.execute(select(db.rule_versions).where(db.rule_versions.c.stage.in_(["shadow", "submitted"])).order_by(db.rule_versions.c.rule_id))])


def _public(server: dict) -> dict:
    return {**server, "tools": [{k: v for k, v in t.items() if k in Tool.model_fields} for t in server.get("tools", [])]}


# ---------- 事件入库 ----------

def ingest(store, batch: list[dict]) -> int:
    """网关上报的一批事件。整批合起来写：高峰时每秒几百条，逐条写库跟不上。"""
    from . import dlp, incidents, nhi, outside, tasks
    shadow: dict[str, list[dict]] = {"shadow_counts": [], "shadow_record": []}
    events, snaps, boxes = [], {}, {}
    for e in batch:
        if e.get("event_type") in shadow:
            shadow[e.pop("event_type")].append(e)
            continue
        if snap := e.pop("tool_snapshot", None):
            snaps[e["id"]] = snap
        if box := e.pop("original", None):
            boxes[e["id"]] = box
        events.append(e)
    with store.write() as c:
        for kind, rows in shadow.items():
            t = db.shadow_counts if kind == "shadow_counts" else db.shadow_records
            if rows:
                known = set(c.execute(select(t.c.id).where(t.c.id.in_([e["id"] for e in rows]))).scalars())
                new = {e["id"]: {k.name: e.get(k.name) for k in t.c} for e in rows if e["id"] not in known}
                db.insert_many(c, t, list(new.values()))
        if not events:
            return 0
        apps, servers = ({d["id"]: d for d in db.all_docs(c, t)} for t in (db.apps, db.servers))
        keep = {}
        for e in events:
            if e["id"] in boxes and (days := int((apps.get(e.get("app_id") or "") or {}).get("keep_original_days") or 0)):
                e["has_original"], keep[e["id"]] = True, days  # 密文不进审计链，也不转发 SIEM，这里只留个标记
        fresh = store.append_events(c, events)
        db.insert_many(c, db.originals, [{
            "event_id": e["id"], "app_id": e["app_id"], "trace_id": e.get("trace_id"), "ts": e["ts"], "expires_at": (datetime.fromisoformat(e["ts"]) + timedelta(days=keep[e["id"]])).isoformat(),
            **{k: boxes[e["id"]][k] for k in ("kid", "nonce", "data", "cut")}} for e in fresh if e["id"] in keep])
        db.insert_many(c, db.rule_hits, [{"event_id": e["id"], "rule_id": h["rule_id"], "ts": e["ts"], "mode": h["mode"], "enforced": h["enforced"]} for e in fresh for h in e.get("hits") or []])
        _daily(c, fresh)
        _discover(c, fresh)
        nhi.track(store, c, fresh)
        dlp.watch(store, c, fresh)
        tasks.watch(store, c, fresh)
        outside.count_languages(c, fresh)
        _alert(c, fresh, apps, servers)
        for e in fresh:
            if e["id"] in snaps:
                _tool_changed(store, c, snaps[e["id"]])
        incidents.attach(store, c)
    return len(fresh)


def _daily(c: Connection, batch: list[dict]):
    keys, calls, users = ("day", "checkpoint", "decision", "effect", "app_id", "agent_id", "server"), {}, {}
    for e in batch:
        if e.get("event_type") != "checkpoint":
            continue
        k = (e["ts"][:10], *(e.get(x) or "" for x in keys[1:]))
        old = calls.get(k)
        calls[k] = {**dict(zip(keys, k, strict=True)), "calls": (old["calls"] if old else 0) + 1, "last_ts": max(e["ts"], old["last_ts"] if old else "")}
        if e.get("user_id") and e.get("agent_id"):
            k = (e["ts"][:10], e["user_id"], e["agent_id"])
            old = users.get(k)
            # 一次工具调用有好几条记录，只在授权那一条上计次数
            users[k] = {"day": k[0], "user_id": k[1], "agent_id": k[2], "user_name": e.get("user_name") or "", "calls": (old["calls"] if old else 0) + int(e.get("checkpoint") == "C2"),
                        "last_ts": max(e["ts"], old["last_ts"] if old else "")}
    db.add_many(c, db.event_daily, keys, [calls[k] for k in sorted(calls)])
    db.add_many(c, db.user_daily, ("day", "user_id", "agent_id"), [users[k] for k in sorted(users)], latest=("last_ts", "user_name"))


def _discover(c: Connection, batch: list[dict]):
    found: dict[str, dict] = {}
    for e in batch:
        if e.get("rule_id") == "c0.unregistered-server":
            kind, name = "mcp_server", e["server"]
        elif e.get("rule_id") == "c2.shadow-agent":
            kind, name = "agent", e.get("agent_id") or f"匿名调用（{e['server']}）"
        else:
            continue
        key = f"{kind}:{name}"[:200]
        old = found.get(key)
        found[key] = {"key": key, "kind": kind, "name": name, "source": "MCP 网关", "status": "new", "count": (old["count"] if old else 0) + 1,
                      "first_ts": old["first_ts"] if old else e["ts"], "last_ts": e["ts"], "detail": e.get("detail", "")}
    if found:
        db.add_many(c, db.discovered, ("key",), list(found.values()), add="count", latest=("last_ts", "detail"))


def _alert(c: Connection, batch: list[dict], apps: dict, servers: dict):
    """同一种情况合成一条告警，只加次数。"""
    groups: dict[str, list] = {}
    for e in batch:
        if e.get("event_type") != "checkpoint" or e.get("effect") == "pending":
            continue
        failed = e.get("effect") in ("fail_open", "fail_closed")
        hard = e.get("effect") == "blocked" and not e.get("rule_id")
        bad = e.get("decision") in ("deny", "confirm", "strip") and e.get("mode") in ("alert", "block")
        log_only = e.get("mode") == "alert" and e.get("hits")
        if not (failed or hard or bad or log_only or e.get("rule_id") in ALWAYS_ALERT):
            asked = next((h for h in e.get("hits") or [] if h.get("alert")), None)
            if not asked:
                continue
            e = {**e, **{k: asked[k] for k in ("rule_id", "rule_name", "mode", "severity")}}
        title = ("检测不可用，按故障策略放行" if e["effect"] == "fail_open" else "检测不可用，按故障策略拒绝") if failed else e.get("rule_name") or e.get("detail") or "拦截"
        key = "|".join(str(e.get(k) or "") for k in ("rule_id", "effect", "app_id", "agent_id", "user_id", "server", "tool")) + ("" if e.get("rule_id") else "|" + title)
        g = groups.setdefault(key, [0, e["ts"], title, e])
        g[0], g[3] = g[0] + 1, e
    if not groups:
        return
    a = db.alerts
    live = {r.key: r.id for r in c.execute(select(a.c.key, a.c.id).where(a.c.key.in_(list(groups)), a.c.status.in_(["open", "reviewing"])))}
    new = []
    for key, (n, first, title, e) in groups.items():
        r = risk.assess(e, servers.get(e.get("server") or ""), apps.get(e.get("app_id") or ""))
        common = {"last_ts": e["ts"], "trace_id": e.get("trace_id"), "event_id": e["id"], "risk": r["risk"], "suggestion": r["suggestion"], "risk_reason": r["reason"],
                  "factors": r["factors"], "covered_by": r["covered_by"], "signature": r["signature"]}
        if key in live:
            c.execute(update(a).where(a.c.id == live[key]).values(count=a.c.count + n, **common))
        else:
            new.append({
                "id": uuid.uuid4().hex[:12], "key": key, "status": "open", "severity": e.get("severity") or "medium", "rule_id": e.get("rule_id"), "rule_name": e.get("rule_name"),
                "checkpoint": e.get("checkpoint"), "title": title, "app_id": e.get("app_id"), "agent_id": e.get("agent_id"), "user_name": e.get("user_name"),
                "server": e.get("server"), "tool": e.get("tool"), "mode": e.get("mode"), "effect": e.get("effect"), "count": n, "first_ts": first, **common})
    db.insert_many(c, a, new)


# ---------- 告警处理 ----------

HANDLING = {"allow_log": "closed", "review": "reviewing", "block": "attack"}


def history(c: Connection, signature: str) -> dict:
    """同类情况（四个因素和规则都相同）以前是怎么处理的。"""
    a = db.alerts
    rows = c.execute(select(a.c.suggestion, a.c.handling).where(a.c.signature == signature, a.c.handling.is_not(None)).order_by(a.c.handled_at.desc()).limit(20)).all()
    changed: dict[str, int] = {}
    for r in rows:
        if r.handling != r.suggestion:
            changed[r.handling] = changed.get(r.handling, 0) + 1
    top = max(changed, key=changed.__getitem__, default="")
    return {"handled": len(rows), "changed_to": top, "times": changed.get(top, 0), "write_to_policy": changed.get(top, 0) >= risk.REPEAT}


def handle_alert(store, c: Connection, alert_id: str, handling: str, actor: dict, note: str, full: bool):
    a = db.alerts
    row = c.execute(select(a).where(a.c.id == alert_id)).first()
    if not row:
        raise Problem(404, "没有这条告警")
    if row.status not in ("open", "reviewing"):
        raise Problem(409, "这条告警已经处理过")
    if row.risk == "high" and not full:
        raise Problem(403, "高风险告警由安全管理员处理")
    if (row.signature or "").startswith("identity|") and handling == "block":
        raise Problem(409, "这是身份或凭据的提醒，不是调用，没有拦截可言")
    c.execute(update(a).where(a.c.id == alert_id).values(status=HANDLING[handling], handling=handling, handled_by=actor["name"], handled_at=now_iso(), note=note))
    admin_event(store, c, actor, "alert.handle", alert_id, f"建议{risk.SUGGEST_TEXT[row.suggestion]}，实际{risk.SUGGEST_TEXT[handling]}。{note}".strip())


def draft_from_alert(store, c: Connection, alert_id: str, handling: str, actor: dict) -> dict:
    """采纳并存为规则：只生成草稿，照样走测试台和审批（FR-47）。"""
    al = c.execute(select(db.alerts).where(db.alerts.c.id == alert_id)).first()
    if not al:
        raise Problem(404, "没有这条告警")
    if handling == "review":
        raise Problem(409, "“人工研判”不是明确的处理结论，先决定放行还是拦截，再存为规则")
    ev = c.execute(select(db.events.c.payload).where(db.events.c.trace_id == al.trace_id, db.events.c.id == al.event_id)).scalar()
    ev = json.loads(ev) if ev else {}
    allow = handling == "allow_log"
    reason = f"来自告警 {alert_id}：{al.title}"
    base = get_version(c, al.rule_id, c.execute(select(db.rules.c.active_version).where(db.rules.c.id == al.rule_id)).scalar()) if al.rule_id else None
    hint = ""
    if base and base.doc["kind"] in ("content", "field_filter") or base and base.doc["kind"] == "builtin" and not (allow and al.rule_id == "c2.default-deny"):
        if not al.app_id:
            raise Problem(409, "这条告警没有对应的应用，无法只针对它调整；请直接修改规则")
        mode = "observe" if allow else "block"
        rest = [o for o in base.doc["overrides"] if o["apps"] != [al.app_id]]
        rule = Rule(**{**base.doc, "overrides": [{"apps": [al.app_id], "mode": mode}, *rest]})
        hint = f"对 {al.app_id} {'只记录不拦截' if allow else '切到阻断'}，其他应用不变"
    elif allow and al.tool and al.agent_id and al.rule_id == "c2.default-deny":
        slug = re.sub(r"[^a-z0-9]+", "-", f"{al.agent_id}-{al.tool}".lower()).strip("-")[:50]
        nhi = ev.get("identity_path") == "nhi"
        rule = Rule(id=f"c2.{slug}", name=f"{al.agent_id} 使用 {al.tool}"[:80], checkpoint="C2", kind="tool_grant", mode="block", allow_autonomous=nhi,
                    scope={"agents": [al.agent_id], "tools": [f"{al.server}/{al.tool}"]})
        hint = "已按 Agent 自主调用生成授权，请补上参数条件" if nhi else "请补上允许使用的员工角色和参数条件，否则测试不会通过"
    else:
        raise Problem(409, "这类告警不适合自动生成规则，请在策略页手工新建或修改")
    row = c.execute(select(db.rules).where(db.rules.c.id == rule.id)).first()
    if row and (cur := get_version(c, rule.id, row.latest_version)) and cur.version != row.active_version and cur.stage in ("draft", "tested", "shadow", "submitted"):
        # 草稿以生效版本为底，直接存会把别人没走完的修改盖掉
        raise Problem(409, f"这条规则的版本 {cur.version} 还在测试或审批，请等它处理完，或直接在那个版本上改")
    out = propose(store, c, rule, actor, reason, "告警建议")
    c.execute(update(db.alerts).where(db.alerts.c.id == alert_id).values(draft_rule=rule.id))
    return {**out, "hint": hint}


def _tool_changed(store, c: Connection, snap: dict):
    """网关发现工具描述变了：转待复审，并留下新描述供前后对比。"""
    doc = db.get_doc(c, db.servers, snap["server"])
    new = snap["tool"]
    if not doc:
        return
    fp = fingerprint(new)
    cand = {"description": new.get("description") or "", "input_schema": new.get("inputSchema") or {}, "fingerprint": fp, "fp_version": FP_VERSION,
            "title": str(new.get("title") or ""), "annotations": new.get("annotations") or {}, "seen_at": now_iso()}
    tool = next((t for t in doc["tools"] if t["name"] == new["name"]), None)
    if tool is None:
        doc["tools"].append({**Tool(name=new["name"], description=cand["description"], input_schema=cand["input_schema"], fingerprint=fp, fp_version=FP_VERSION, title=cand["title"], annotations=cand["annotations"]).model_dump(), "candidate": None, "findings": []})
    elif tool.get("candidate", None) and tool["candidate"]["fingerprint"] == fp or same_tool(new, tool["fingerprint"], tool.get("fp_version", 1)):
        return
    else:
        tool["candidate"] = cand
        if tool["status"] == "approved":
            tool["status"] = "pending"
    from . import redteam
    redteam.queue(store, c, redteam.users_of_server(c, doc["id"]), f"工具 {doc['id']}/{new['name']} 变了")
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


def has_expired(c: Connection) -> bool:
    t = db.confirmations
    return bool(c.execute(select(t.c.id).where(t.c.status.in_(["pending", "approved"]), t.c.expires_at < now_iso()).limit(1)).first())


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

def _channels_down(c: Connection) -> list[str]:
    """正在用的通道里，哪些推送不出去。没在用的不提示。"""
    down = set(c.execute(select(db.channel_state.c.id).where(db.channel_state.c.status == "down")).scalars())
    used = {d["channel"] for d in db.all_docs(c, db.notify_routes) if d["enabled"]}
    return [d["name"] for d in db.all_docs(c, db.im_channels) if d["id"] in down & used] + (["邮件"] if "mail" in down else [])


def overview(c: Connection, scope) -> dict:
    from . import claims
    e, d, since = db.events, db.event_daily, (datetime.now(UTC) - timedelta(days=6)).isoformat()[:10]
    mine = scope.cond(d)
    rows = c.execute(select(d.c.day.label("d"), d.c.checkpoint, d.c.decision, d.c.effect, func.sum(d.c.calls).label("n")).where(d.c.day >= since, *mine)
                     .group_by(d.c.day, d.c.checkpoint, d.c.decision, d.c.effect)).all()
    cp = and_(e.c.event_type == "checkpoint", *scope.cond(e))
    lat = sorted(c.execute(select(e.c.latency_ms).where(cp, e.c.latency_ms.is_not(None), e.c.ts >= since).order_by(e.c.seq.desc()).limit(5000)).scalars())
    count = lambda q: c.execute(q).scalar() or 0  # noqa: E731
    return {
        "series": [{**dict(r._mapping), "n": int(r.n)} for r in rows],
        "latency_p95": round(lat[int(len(lat) * 0.95)], 1) if lat else None,
        "open_alerts": count(select(func.count()).select_from(db.alerts).where(db.alerts.c.status == "open", *scope.cond(db.alerts))),
        "pending_changes": count(select(func.count()).select_from(db.changes).where(db.changes.c.status == "pending")),
        "channels_down": _channels_down(c),
        "new_assets": count(select(func.count()).select_from(db.discovered).where(db.discovered.c.status == "new")) if scope.all else 0,
        "unclaimed": len(claims.unclaimed(c, scope)),
        "pending_apps": sum(scope.has("apps", a) for a in c.execute(select(db.app_changes.c.app_id)).scalars()),
        "pending_tools": sum(t["status"] == "pending" for s in db.all_docs(c, db.servers) if scope.has("servers", s["id"]) for t in s["tools"]),
        "apps": [{k: a.get(k) for k in ("id", "name", "template", "on_failure", "status", "upstream_base_url")} for a in db.all_docs(c, db.apps) if scope.has("apps", a["id"])],
        "last_by_app": {r[0]: r[1] for r in c.execute(select(d.c.app_id, func.max(d.c.last_ts)).where(*mine).group_by(d.c.app_id)) if r[0]},
        "components": [dict(r._mapping) for r in c.execute(select(db.heartbeats))],
    }
