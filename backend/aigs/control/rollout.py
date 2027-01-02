"""分阶段上线和上线向导（FR-35、FR-36，架构 §16）。

页面上的数字都从审计、登记和阶段状态现算，不另外手填。往前走要流程审批；往回退立即生效，不审批。
"""
import json
from datetime import UTC, datetime, timedelta

from fastapi import Depends
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from ..common import now_iso
from ..policy.models import Rollout
from . import db, requests
from .service import Problem, active_rules, admin_event

STAGES = {"observe": "只观察", "pilot": "小范围试点", "expand": "看数据再扩大", "enforce": "开启拦截"}
ORDER = list(STAGES)
MIN_DAYS = {"observe": 7, "pilot": 7, "expand": 14}
NOTICES = {"policy": "制度告知：员工手册或公告里写明会检查 AI 调用", "consent": "书面告知：员工或合作方签收", "prompt": "使用时告知：应用里有提示"}


class Reason(BaseModel):
    reason: str = Field(min_length=2, max_length=500)


class AdvanceIn(Reason):
    to: str = Field(pattern="^(pilot|expand|enforce)$")
    apps: list[str] = Field([], max_length=500)


class BackIn(Reason):
    to: str = Field(pattern="^(observe|pilot|expand)$")


class NoticeIn(Reason):
    layer: str = Field(pattern="^(policy|consent|prompt)$")
    done: bool = True


def doc(c: Connection) -> dict:
    return db.get_doc(c, db.settings, "rollout") or {}


def current(c: Connection) -> Rollout:
    """从旧版本升级来的没有这一项，按“开启拦截”算，规则照原来的模式工作。"""
    d = doc(c)
    return Rollout(stage=d.get("stage", "enforce"), apps=d.get("apps") or [])


def put(c: Connection, stage: str, apps: list[str], actor: dict, how: str, reason: str):
    d = doc(c)
    log = [*(d.get("log") or []), {"stage": stage, "from": d.get("stage", ""), "apps": apps, "at": now_iso(), "by": actor["name"], "how": how, "reason": reason}][-100:]
    db.put_doc(c, db.settings, "rollout", {**d, "stage": stage, "apps": apps, "since": now_iso(), "log": log})


def _days(n: int) -> str:
    return (datetime.now(UTC) - timedelta(days=n)).date().isoformat()


def _met(c: Connection):
    """条件没有全部满足就不能往前走，没有例外。急着止血时用冻结 Agent、停用服务或吊销，不靠提前开拦截。"""
    if short := [x for x in conditions(c, coverage(c, _days(6)), risk(c)) if not x["ok"]]:
        raise Problem(409, "还差：" + "；".join(f"{x['text']}（{x['now']}）" for x in short))


def _approved(store, c: Connection, ch, actor: dict):
    p = ch.payload
    if current(c).stage != p["from"]:
        raise Problem(409, "提交之后阶段已经变了，请重新提交")
    _met(c)  # 提交到审批之间情况可能变了，生效前再查一次
    put(c, p["to"], p["apps"], {"name": ch.author_name}, f"流程审批，{actor['name']} 通过", ch.reason)


requests.HANDLERS["stage"] = requests.Handler("上线阶段", _approved)


# ---------- 向导上的数据 ----------

def coverage(c: Connection, since: str) -> list[dict]:
    d = db.event_daily
    used = {r.app_id: r for r in c.execute(select(d.c.app_id, func.sum(d.c.calls).label("calls"), func.max(d.c.last_ts).label("last")).where(d.c.day >= since).group_by(d.c.app_id))}
    ro, out = current(c), []
    for a in db.all_docs(c, db.apps):
        u = used.get(a["id"])
        out.append({"id": a["id"], "name": a["name"], "owner": a.get("owner", ""), "calls": int(u.calls) if u else 0, "last_ts": u.last if u else "", "covered": bool(u),
                    "why": "" if u else "还没有把模型地址改到网关" if not a.get("key_hash") else "发过 key，但 7 天内没有流量", "live": ro.stage == "enforce" or a["id"] in ro.apps})
    return sorted(out, key=lambda x: (x["covered"], x["id"]))


def risk(c: Connection) -> dict:
    d, e, t = db.event_daily, db.events, db.appeals
    days: dict[str, dict] = {}
    for r in c.execute(select(d.c.day, d.c.effect, func.sum(d.c.calls).label("n")).where(d.c.day >= _days(6)).group_by(d.c.day, d.c.effect)):
        x = days.setdefault(r.day, {"day": r.day, "calls": 0, "blocked": 0, "unchecked": 0})
        x["calls"] += r.n
        x["blocked"] += r.n if r.effect in ("blocked", "fail_closed") else 0
        x["unchecked"] += r.n if r.effect in ("fail_open", "fail_closed") else 0
    last = sorted(x for x in c.execute(select(e.c.latency_ms).where(e.c.event_type == "checkpoint", e.c.latency_ms.is_not(None)).order_by(e.c.seq.desc()).limit(2000)).scalars() if x is not None)
    week = (datetime.now(UTC) - timedelta(days=7)).isoformat()
    asked = dict(c.execute(select(t.c.status, func.count()).where(t.c.created_at >= week).group_by(t.c.status)).all())
    total = {k: sum(x[k] for x in days.values()) for k in ("calls", "blocked", "unchecked")}
    return {**total, "days": [days[k] for k in sorted(days)], "latency_p50": last[len(last) // 2] if last else None, "latency_p95": last[int(len(last) * 0.95)] if last else None, "samples": len(last),
            "appeals": sum(asked.values()), "appeals_open": asked.get("open", 0) + asked.get("waiting", 0), "appeals_right": asked.get("allowed", 0) + asked.get("adjust", 0)}


def conditions(c: Connection, cover: list[dict], r: dict) -> list[dict]:
    """离开当前阶段要满足什么。"""
    d, ro = doc(c), current(c)
    if ro.stage == "enforce":
        return []
    since = d.get("since") or now_iso()
    days = (datetime.now(UTC) - datetime.fromisoformat(since)).days
    need = MIN_DAYS[ro.stage]
    told = d.get("notices") or {}
    al = db.alerts
    high = c.execute(select(func.count()).select_from(al).where(al.c.status.in_(["open", "reviewing"]), al.c.risk == "high")).scalar() or 0
    rate = r["unchecked"] / r["calls"] if r["calls"] else 0
    out = [(f"在“{STAGES[ro.stage]}”至少运行 {need} 天", days >= need, f"已经 {days} 天"),
           ("有应用的流量经过网关", any(x["covered"] for x in cover), f"{sum(x['covered'] for x in cover)} 个应用有流量"),
           ("三层告知都已完成", all((told.get(k) or {}).get("done") for k in NOTICES), f"完成 {sum(bool((told.get(k) or {}).get('done')) for k in NOTICES)}/3"),
           ("7 天内没检测到的请求低于 1%", rate < 0.01, f"{rate:.2%}")]
    if ro.stage != "observe":
        out += [("误拦申诉都处理完了", r["appeals_open"] == 0, f"还有 {r['appeals_open']} 条"), ("高风险告警都处理完了", high == 0, f"还有 {high} 条")]
    if ro.stage == "expand":
        out += [("有流量的应用都在名单里", all(x["live"] for x in cover if x["covered"]), f"{sum(x['covered'] and not x['live'] for x in cover)} 个不在")]
    return [{"text": t, "ok": bool(ok), "now": now} for t, ok, now in out]


def powers(c: Connection, settings) -> list[dict]:
    """我们拿了哪些权限：按现在的配置列，没开的不列。"""
    keep = [a["name"] for a in db.all_docs(c, db.apps) if a.get("keep_original_days")]
    out = [["经过网关的模型调用和工具调用", "检测注入、敏感信息和越权调用", "命中了什么、脱敏后的片段、谁发起的、时间", "提示词和回答的原文不保存"],
           ["员工身份（登录令牌）", "知道是谁发起的，按角色授权", "编号、姓名、部门、角色", "密码，登录由身份系统完成"]]
    if keep:
        out.append(["命中规则时的原文", "复核误拦", f"{'、'.join(keep)} 命中规则的那几次，加密保存", "没命中的请求；查看要两个人授权"])
    if db.all_docs(c, db.connectors):
        out.append(["凭据产品", "代替 Agent 取用凭据", "登记过的那几条引用", "不落盘、不进日志"])
    if c.execute(select(func.count()).select_from(db.users)).scalar():
        out.append(["员工目录（身份系统推送）", "离职后立即收回权限", "账号、邮箱、部门、在职状态", "工资、考勤等其他资料，对方不推就没有"])
    if db.all_docs(c, db.im_channels):
        out.append(["IM 应用", "推送审批和提醒", "只能给绑定过的人发消息", "聊天记录"])
    if settings.siem_url:
        out.append(["SIEM 地址", "转发审计", "只发送，不读取", "SIEM 里的其他日志"])
    return [dict(zip(("name", "why", "sees", "hidden"), x, strict=True)) for x in out]


def register(app, store, settings, need):
    @app.get("/api/rollout")
    def view(user: dict = Depends(need("rollout", "view"))):
        from . import access, claims
        with store.read() as c:
            d, ro = doc(c), current(c)
            cover, r = coverage(c, _days(6)), risk(c)
            e, ch = db.events, db.changes
            pending = c.execute(select(ch).where(ch.c.kind == "stage", ch.c.status == "pending")).first()
            did = [json.loads(p) for p in c.execute(select(e.c.payload).where(e.c.event_type == "admin").order_by(e.c.seq.desc()).limit(40)).scalars()]
            capped = [x.name for x in active_rules(c) if x.enabled and x.mode == "block"] if ro.stage != "enforce" else []
            return {"stage": ro.stage, "stages": STAGES, "apps": ro.apps, "since": d.get("since"), "log": list(reversed(d.get("log") or [])), "conditions": conditions(c, cover, r), "coverage": cover, "risk": r,
                    "powers": powers(c, settings), "notices": [{"id": k, "text": v, **((d.get("notices") or {}).get(k) or {"done": False})} for k, v in NOTICES.items()], "capped": capped,
                    "did": [{k: x.get(k) for k in ("id", "ts", "user_name", "action", "target", "detail", "change_id")} for x in did],
                    "unowned": sum(not x["owner"] for x in cover), "unclaimed": len(claims.unclaimed(c, access.Scope(c, None))), "pending": {"to": pending.payload["to"], "by": pending.author_name, "at": pending.created_at} if pending else None}

    @app.post("/api/rollout/advance")
    def advance(body: AdvanceIn, user: dict = Depends(need("rollout"))):
        with store.write() as c:
            ro = current(c)
            if ORDER.index(body.to) != ORDER.index(ro.stage) + (0 if body.to == ro.stage == "expand" else 1):
                raise Problem(409, f"现在是“{STAGES[ro.stage]}”，只能走到下一步")
            known = {a["id"] for a in db.all_docs(c, db.apps)}
            apps = [] if body.to == "enforce" else list(dict.fromkeys(body.apps))
            if body.to != "enforce" and (not apps or set(apps) - known):
                raise Problem(422, "请选择先对哪几个应用开拦截")
            _met(c)
            live = [r.name for r in active_rules(c) if r.enabled and (r.mode == "block" or any(o.mode == "block" for o in r.overrides))]
            facts = [["变化", f"{STAGES[ro.stage]} → {STAGES[body.to]}"], ["对哪些应用拦截", "全部" if body.to == "enforce" else "、".join(apps)], ["会开始拦截的规则", f"{len(live)} 条" + (f"：{'、'.join(live[:8])}" if live else "")],
                     ["条件", "全部满足；" + "；".join(f"{x['text']}（{x['now']}）" for x in conditions(c, coverage(c, _days(6)), risk(c)))]]
            return {"change_id": requests.submit(store, c, "stage", body.to, f"上线：走到“{STAGES[body.to]}”", facts, {"from": ro.stage, "to": body.to, "apps": apps}, user, body.reason)}

    @app.post("/api/rollout/rollback")
    def back(body: BackIn, user: dict = Depends(need("rollback"))):
        """退回不审批，立即生效。"""
        with store.write() as c:
            ro = current(c)
            if ORDER.index(body.to) >= ORDER.index(ro.stage):
                raise Problem(409, f"现在是“{STAGES[ro.stage]}”，只能往回退")
            apps = [] if body.to == "observe" else ro.apps or next((x["apps"] for x in reversed(doc(c).get("log") or []) if x["stage"] == body.to and x["apps"]), [])
            if body.to != "observe" and not apps:
                raise Problem(409, "没有试点名单可以恢复，请直接退回“只观察”")
            put(c, body.to, apps, user, "一键退回", body.reason)
            store.bump(c)
            admin_event(store, c, user, "rollout.back", body.to, f"上线阶段从“{STAGES[ro.stage]}”退回“{STAGES[body.to]}”：{body.reason}")
        return {"ok": True}

    @app.post("/api/rollout/notice")
    def notice(body: NoticeIn, user: dict = Depends(need("rollout"))):
        with store.write() as c:
            d = doc(c)
            db.put_doc(c, db.settings, "rollout", {**d, "notices": {**(d.get("notices") or {}), body.layer: {"done": body.done, "by": user["name"], "at": now_iso(), "note": body.reason}}})
            admin_event(store, c, user, "rollout.notice", body.layer, f"{NOTICES[body.layer].split('：')[0]}{'已完成' if body.done else '改为未完成'}：{body.reason}")
        return {"ok": True}

