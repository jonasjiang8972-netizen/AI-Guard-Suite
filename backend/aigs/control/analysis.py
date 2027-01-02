"""服务商数据分析（FR-52）：在客户环境里算，只带走汇总数字。

- 只有批下来临时授权、用多因素认证登录的服务商账号能用；客户的审计和安全管理员能看到每一次算了什么、带走了什么。
- 样本数少于 10 的格子不给数；有格子被藏起来时也不给合计，免得用减法推回去。其余的数四舍五入到 5。
- 应用和 Agent 换成代号，代号每次分析重新编。没有任何原文片段。
"""
import csv
import io
import json
import random
import uuid

from fastapi import Depends
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, insert, select
from sqlalchemy.engine import Connection

from ..common import now_iso
from . import db, nhi
from .service import Problem

LEAST, STEP = 10, 5
DIMS = {"day": "日期", "checkpoint": "检查点", "decision": "判定", "effect": "结果", "app_id": "应用（代号）", "agent_id": "Agent（代号）"}
HIT_DIMS = {"day": "日期", "rule_id": "规则", "mode": "模式", "enforced": "是否生效"}


class RunIn(BaseModel):
    source: str = Field(pattern="^(calls|hits|languages)$")
    dims: list[str] = Field(min_length=1, max_length=3)
    days: int = Field(30, ge=1, le=90)
    purpose: str = Field(min_length=5, max_length=300)


def _cells(c: Connection, body: RunIn) -> list[tuple[tuple, int]]:
    since = nhi._ago(days=body.days - 1)[:10]
    if body.source == "hits":
        t = db.rule_hits
        cols = {"day": func.substr(t.c.ts, 1, 10), "rule_id": t.c.rule_id, "mode": t.c.mode, "enforced": t.c.enforced}
        use, where, n = [cols[k].label(k) for k in body.dims], t.c.ts >= since, func.count()
    elif body.source == "languages":
        t = db.lang_daily
        use, where, n = [t.c[k] for k in body.dims], t.c.day >= since, func.sum(t.c.calls)
    else:
        t = db.event_daily
        use, where, n = [t.c[k] for k in body.dims], t.c.day >= since, func.sum(t.c.calls)
    return [(tuple(r[:-1]), int(r[-1])) for r in c.execute(select(*use, n.label("n")).where(where).group_by(*use))]


def hide(rows: list[tuple[tuple, int]], dims: list[str]) -> dict:
    """藏起小格子、取整、换代号。"""
    names: dict[tuple, str] = {}
    for k, label in (("app_id", "应用"), ("agent_id", "Agent")):
        if k in dims:
            values = sorted({r[0][dims.index(k)] or "" for r in rows})
            random.shuffle(values)
            names |= {(k, v): f"{label} {n + 1}" if v else "无" for n, v in enumerate(values)}
    shown = [([names.get((d, v or ""), str(v)) for d, v in zip(dims, key, strict=True)], round(n / STEP) * STEP) for key, n in rows if n >= LEAST]
    hidden = sum(n < LEAST for _, n in rows)
    return {"rows": [[*k, n] for k, n in sorted(shown)], "hidden": hidden, "total": None if hidden else sum(n for _, n in shown)}


def register(app, store, settings, need):
    t = db.analysis_runs

    @app.get("/api/analysis")
    def view(user: dict = Depends(need("analysis", "view"))):
        with store.read() as c:
            rows = c.execute(select(t).order_by(t.c.ts.desc()).limit(100)).all()
            return {"items": [dict(r._mapping) for r in rows if not user.get("vendor") or r.user_id == user["id"]], "sources": {"calls": {"name": "检查次数", "dims": DIMS}, "hits": {"name": "规则命中", "dims": HIT_DIMS}, "languages": {"name": "语言", "dims": {"day": "日期", "lang": "语言"}}}, "least": LEAST}

    @app.post("/api/analysis")
    def run(body: RunIn, user: dict = Depends(need("analysis", "view"))):
        ok = {"calls": DIMS, "hits": HIT_DIMS, "languages": {"day": 1, "lang": 1}}[body.source]
        if set(body.dims) - set(ok) or len(set(body.dims)) != len(body.dims):
            raise Problem(422, "分组的字段不对")
        with store.write() as c:
            out, rid = hide(_cells(c, body), body.dims), uuid.uuid4().hex[:12]
            c.execute(insert(t).values(id=rid, ts=now_iso(), user_id=user["id"], user_name=user["name"], purpose=body.purpose, doc={**body.model_dump(exclude={"purpose"}), **out}, taken=0))
            _log(c, user, "analysis.run", rid, f"分析“{body.source}”按 {'、'.join(body.dims)}，近 {body.days} 天，{len(out['rows'])} 格，藏起 {out['hidden']} 格。用途：{body.purpose}")
        return {"id": rid, **out}

    def _log(c, user, action, target, detail):
        store.append_event(c, {"id": uuid.uuid4().hex, "ts": now_iso(), "event_type": "vendor", "component": "control", "action": action, "target": target, "detail": detail, "user_id": user["id"], "user_name": user["name"], "decision": "allow", "effect": "passed"})

    @app.get("/api/analysis/{rid}/take")
    def take(rid: str, user: dict = Depends(need("analysis", "view"))):
        """带出结果：只有当时算出来的那张汇总表，每次都记。"""
        with store.write() as c:
            r = c.execute(select(t).where(t.c.id == rid)).first()
            if not r or user.get("vendor") and r.user_id != user["id"]:
                raise Problem(404, "没有这次分析")
            c.execute(t.update().where(t.c.id == rid).values(taken=r.taken + 1))
            _log(c, user, "analysis.take", rid, f"带出分析结果：{len(r.doc['rows'])} 行汇总数字")
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([*r.doc["dims"], "count"])
        w.writerows(r.doc["rows"])
        return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"content-disposition": f'attachment; filename="analysis-{rid}.csv"', "x-aigs-note": json.dumps({"hidden": r.doc["hidden"]})})
