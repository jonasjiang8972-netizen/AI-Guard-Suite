"""一次任务的调用异常（FR-08）和污点标记。判断规则在 policy/tasks.py，这里管存取、告警和暂停 Agent。"""
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, insert, select, update
from sqlalchemy.engine import Connection

from ..common import now_iso
from ..policy.evaluate import Ctx, Posture, mode_of
from ..policy.models import Rule
from ..policy.tasks import IDLE_MINUTES, LIMITS, step
from . import appeals, db, rollout
from .service import SYSTEM, admin_event, get_version


def _ago(ts: str | None = None, **kw) -> str:
    at = datetime.fromisoformat(ts) if ts else datetime.now(UTC)
    return (at - timedelta(**kw)).isoformat(timespec="milliseconds")


def _rules(c: Connection) -> dict[str, Rule]:
    out = {}
    for r in c.execute(select(db.rules).where(db.rules.c.id.in_(list(LIMITS)))):
        if v := get_version(c, r.id, r.active_version):
            out[r.id] = Rule(**{**v.doc, "version": v.version})
    return {k: r for k, r in out.items() if r.enabled}


def watch(store, c: Connection, batch: list[dict]):
    """每批审计入库时调用一次。只看真正放行、发到后端去的工具调用。"""
    calls = [e for e in batch if e.get("task") and e.get("checkpoint") == "C2" and e.get("effect") == "passed" and e.get("tool")]
    if not calls:
        return
    from . import nhi
    t, rules = db.task_state, _rules(c)
    posture = Posture(rollout.current(c), appeals.live(c))
    rows = {r.id: r for r in c.execute(select(t).where(t.c.id.in_({e["task"] for e in calls})))}
    now: dict[str, dict] = {}
    for e in calls:
        key = e["task"]
        if key not in now:
            r = rows.get(key)
            fresh = not r or r.last_ts < _ago(e["ts"], minutes=IDLE_MINUTES)
            now[key] = {"agent_id": e.get("agent_id") or "", "first_ts": e["ts"] if fresh else r.first_ts, "last_ts": e["ts"], "doc": {} if fresh else dict(r.doc)}
        st = now[key]
        st["last_ts"] = max(st["last_ts"], e["ts"])
        agent = db.get_doc(c, db.agents, e.get("agent_id") or "") or {}
        limits = {k: rules[k].limit or d if k in rules else 0 for k, d in LIMITS.items()}
        if limits["c2.call-limit"] and agent.get("max_calls"):
            limits["c2.call-limit"] = agent["max_calls"]
        call = {"server": e.get("server"), "tool": e["tool"], "args_hash": e.get("content_hash"), "outbound": e.get("outbound")}
        for rid, why in step(st["doc"], call, limits):
            rule = rules[rid]
            mode = mode_of(rule, Ctx(app=e.get("app_id") or "", agent=e.get("agent_id") or "", server=e.get("server") or "", tool=e["tool"], user=e.get("user_id") or "", posture=posture))
            stop = mode == "block" and agent.get("status") == "active"
            detail = f"{why}。{'已暂停这个 Agent，查清后由安全管理员恢复' if stop else '没有暂停它'}。链路 {e.get('trace_id')}"
            nhi.identity_event(store, c, "task.unusual", e.get("agent_id") or "", f"{rule.name}：{detail}", trace_id=e.get("trace_id"), agent_id=e.get("agent_id"), app_id=e.get("app_id"), rule_id=rid, mode=mode)
            if stop:
                db.put_doc(c, db.agents, agent["id"], {**agent, "status": "suspended"})
                agent = {**agent, "status": "suspended"}
                store.bump(c)
                admin_event(store, c, SYSTEM, "agent.suspend", agent["id"], f"{rule.name}：{why}")
            if mode != "observe":
                nhi.notice(store, c, rule.name, e.get("agent_id") or "没有登记的 Agent", detail, "high" if stop else rule.severity, {**e, "hits": []}, owner=agent.get("owner") or "")
    for key, st in now.items():
        if key in rows:
            c.execute(update(t).where(t.c.id == key).values(**st))
        else:
            c.execute(insert(t).values(id=key, **st))


def reset(c: Connection, agent_id: str):
    """恢复 Agent 时从头数，否则下一次调用又会被暂停，或者再也不报。"""
    c.execute(delete(db.task_state).where(db.task_state.c.agent_id == agent_id))


def taint(c: Connection, key: str, seconds: int, server: str):
    t, until = db.taints, (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat(timespec="milliseconds")
    if c.execute(update(t).where(t.c.id == key).values(server=server, until=until)).rowcount == 0:
        c.execute(insert(t).values(id=key, server=server, until=until))


def tainted(c: Connection, key: str) -> str:
    return c.execute(select(db.taints.c.server).where(db.taints.c.id == key, db.taints.c.until > now_iso())).scalar() or ""


def purge(c: Connection):
    c.execute(delete(db.taints).where(db.taints.c.until <= now_iso()))
    c.execute(delete(db.task_state).where(db.task_state.c.last_ts < _ago(hours=24)))
