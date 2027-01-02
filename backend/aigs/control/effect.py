"""效能管理（FR-43，前端 P-15，架构 §18）：五组数字，只算数量和占比，每个都注明来源。

同一份数据给三个地方用：页面、只读接口，以及产品自带的 MCP 服务（让客户自己的 AI 来查）。MCP 服务也按提问人的权限过滤，没有写操作。
"""
import json
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from . import access, claims, db, rollout, score
from .service import Problem, admin_event

GOOD, BAD, WAIT = "good", "bad", "wait"


def _since(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days - 1)).isoformat()[:10]


def _row(name: str, parts: list[tuple[str, int, str]], source: str, link: str = "", value: str = "") -> dict:
    total = sum(n for _, n, _ in parts)
    return {"name": name, "value": value or str(total), "parts": [{"name": k, "n": n, "tone": t, "share": round(n / total, 4) if total else 0} for k, n, t in parts], "source": source, "link": link}


def groups(c: Connection, sc: access.Scope, days: int, domain: str = "") -> list[dict]:
    if domain:
        sc = access.Scope(c, frozenset({domain}) if sc.all or domain in sc.domains else frozenset())
    since, d = _since(days), db.event_daily
    mine = sc.cond(d)
    docs = lambda t, kind: [x for x in db.all_docs(c, t) if sc.has(kind, x["id"])]  # noqa: E731
    apps, agents, servers = docs(db.apps, "apps"), [a for a in docs(db.agents, "agents") if a["status"] != "retired"], docs(db.servers, "servers")
    used = {k: set(c.execute(select(d.c[k]).where(d.c.day >= since, *mine).distinct()).scalars()) for k in ("app_id", "agent_id", "server")}
    by = {}
    for r in c.execute(select(d.c.checkpoint, d.c.effect, d.c.decision, func.sum(d.c.calls).label("n")).where(d.c.day >= since, *mine).group_by(d.c.checkpoint, d.c.effect, d.c.decision)):
        by[r.checkpoint, r.effect, r.decision] = int(r.n)
    n = lambda f: sum(v for k, v in by.items() if f(*k))  # noqa: E731
    stop, skip, edit, ask = (n(lambda c_, e, d_, w=w: e in w) for w in (("blocked",), ("fail_open", "fail_closed"), ("modified",), ("pending",)))
    calls = n(lambda *_: True)
    t = db.appeals
    asked = [r for r in c.execute(select(t).where(t.c.created_at >= since)) if sc.allows({"app_id": r.app_id, "agent_id": r.agent_id, "server": r.server})]
    wrong = sum(r.status in ("allowed", "adjust") for r in asked)
    a = db.alerts
    al = dict(c.execute(select(a.c.status, func.count()).where(a.c.last_ts >= since, *sc.cond(a)).group_by(a.c.status)).all())
    i = db.incidents
    inc = c.execute(select(i.c.created_at, i.c.first_handled_at, i.c.closed_at, i.c.status).where(i.c.created_at >= since, *sc.cond(i))).all()
    took = sorted((datetime.fromisoformat(x.first_handled_at) - datetime.fromisoformat(x.created_at)).total_seconds() / 60 for x in inc if x.first_handled_at)
    un = claims.unclaimed(c, sc)
    levels = [s["level"] for k, s in score.everyone(c).items() if sc.has("agents", k)]
    sec = dict(c.execute(select(db.secrets.c.status, func.count()).group_by(db.secrets.c.status)).all()) if sc.all else {}
    e = db.events
    lat = sorted(c.execute(select(e.c.latency_ms).where(e.c.event_type == "checkpoint", e.c.latency_ms.is_not(None), *sc.cond(e)).order_by(e.c.seq.desc()).limit(2000)).scalars())
    fresh = (datetime.now(UTC) - timedelta(minutes=2)).isoformat()
    beats = [r.ts >= fresh for r in c.execute(select(db.heartbeats))]
    new = c.execute(select(func.count()).select_from(db.discovered).where(db.discovered.c.status == "new")).scalar() or 0 if sc.all else 0
    seen = lambda rows, k: sum(x["id"] in used[k] for x in rows)  # noqa: E731
    cover = lambda label, rows, k, link: _row(label, [("流量经过网关", seen(rows, k), GOOD), ("登记了，没有流量", len(rows) - seen(rows, k), WAIT)], f"资产登记、近 {days} 天的审计", link)  # noqa: E731
    return [
        {"id": "cover", "name": "覆盖范围", "rows": [cover("应用", apps, "app_id", "assets/apps"), cover("Agent", agents, "agent_id", "assets/agents"), cover("MCP 服务", servers, "server", "assets/servers"),
                                                   _row("发现了还没登记", [("没登记", new, BAD)], "MCP 网关", "assets/discovered")]},
        {"id": "control", "name": "管控效果", "rows": [_row("检查过的请求", [("放行", calls - stop - skip - edit - ask, GOOD), ("改写后放行", edit, GOOD), ("拦截", stop, BAD), ("等本人确认", ask, WAIT), ("没检测到", skip, WAIT)], "审计记录", "audit/checkpoint"),
                                                    _row("误拦申诉", [("确认误拦", wrong, BAD), ("其他", len(asked) - wrong, GOOD)], "申诉记录", "alerts/appeals")]},
        {"id": "data", "name": "数据保护", "rows": [_row("敏感内容", [("脱敏或剥离", edit, GOOD), ("整条拦下", n(lambda c_, e_, d_: c_ in ("C3", "C4") and e_ == "blocked"), GOOD), ("没检测到", skip, WAIT)], "审计记录", "audit/checkpoint"),
                                                 *([_row("散落的明文密钥", [("已处理", sum(v for k, v in sec.items() if k != "open"), GOOD), ("没处理", sec.get("open", 0), BAD)], "密钥扫描报告", "assets/identity")] if sc.all else [])]},
        {"id": "risk", "name": "风险状况", "rows": [_row("Agent 风险", [("高", levels.count("high"), BAD), ("中", levels.count("medium"), WAIT), ("低", levels.count("low"), GOOD), ("依据不够", levels.count(""), WAIT)], "风险打分", "assets/risk"),
                                                 _row("告警", [("处理完", sum(al.get(k, 0) for k in ("attack", "false_positive", "closed")), GOOD), ("处理中", al.get("reviewing", 0), WAIT), ("没处理", al.get("open", 0), BAD)], "告警记录", "alerts/list"),
                                                 _row("事件", [("已关闭", sum(x.status == "closed" for x in inc), GOOD), ("没关闭", sum(x.status != "closed" for x in inc), BAD)], "事件中心", "alerts/incidents", f"{len(inc)}，一半在 {took[len(took) // 2]:.0f} 分钟内开始处理" if took else ""),
                                                 _row("资产归属", [("有归属", len(apps) + len(agents) + len(servers) - sum(x["kind"] in ("app", "agent", "server") for x in un), GOOD), ("待认领", len(un), BAD)], "待认领清单", "assets/claims")]},
        {"id": "run", "name": "运行状况", "rows": [_row("网关组件", [("正常", sum(beats), GOOD), ("失联", len(beats) - sum(beats), BAD)], "组件心跳", "overview"),
                                                _row("检查多花的时间", [], "最近 2,000 次检查", "", f"一半在 {lat[len(lat) // 2]:.0f} 毫秒内，95% 在 {lat[int(len(lat) * 0.95)]:.0f} 毫秒内" if lat else "没有数据")]},
    ]


def trend(c: Connection, sc: access.Scope, days: int, domain: str = "") -> list[dict]:
    if domain:
        sc = access.Scope(c, frozenset({domain}) if sc.all or domain in sc.domains else frozenset())
    d, out = db.event_daily, {}
    for r in c.execute(select(d.c.day, d.c.effect, func.sum(d.c.calls).label("n")).where(d.c.day >= _since(days), *sc.cond(d)).group_by(d.c.day, d.c.effect).order_by(d.c.day)):
        x = out.setdefault(r.day, {"day": r.day, "calls": 0, "blocked": 0, "modified": 0, "unchecked": 0})
        x["calls"] += int(r.n)
        if k := {"blocked": "blocked", "modified": "modified", "fail_open": "unchecked", "fail_closed": "unchecked"}.get(r.effect):
            x[k] += int(r.n)
    return list(out.values())


def gaps(c: Connection, sc: access.Scope) -> list[dict]:
    """还没覆盖到、还没做完的事，带原因。"""
    out = [{"kind": "应用", "name": f"{x['id']} {x['name']}", "why": x["why"]} for x in rollout.coverage(c, _since(7)) if not x["covered"] and sc.has("apps", x["id"])]
    out += [{"kind": x["kind_label"], "name": x["name"], "why": "；".join(x["why"])} for x in claims.unclaimed(c, sc)]
    if sc.all:
        out += [{"kind": "没登记", "name": r.name, "why": r.detail or ""} for r in c.execute(select(db.discovered).where(db.discovered.c.status == "new"))]
        out += [{"kind": "上线条件", "name": x["text"], "why": x["now"]} for x in rollout.conditions(c, rollout.coverage(c, _since(7)), rollout.risk(c)) if not x["ok"]]
    return out


def brief(gs: list[dict], days: int) -> str:
    """汇报用的文字版。"""
    out = [f"# AI 安全管控情况（近 {days} 天）\n"]
    for g in gs:
        out.append(f"## {g['name']}\n")
        for r in g["rows"]:
            parts = "，".join(f"{p['name']} {p['n']}（{p['share']:.0%}）" for p in r["parts"])
            out.append(f"- {r['name']}：{r['value']}{f'，其中{parts}' if parts else ''}。来源：{r['source']}")
        out.append("")
    return "\n".join(out)


TOOLS = [
    {"name": "metrics.query", "description": "查询 AI 安全管控的五组指标：覆盖范围、管控效果、数据保护、风险状况、运行状况。只读", "args": {"days": {"type": "integer", "minimum": 1, "maximum": 90, "default": 30}, "domain": {"type": "string", "description": "资源域编号，不填是全部"}}},
    {"name": "metrics.trend", "description": "按天的检查、拦截、改写和没检测到的次数。只读", "args": {"days": {"type": "integer", "minimum": 1, "maximum": 90, "default": 30}, "domain": {"type": "string"}}},
    {"name": "metrics.gaps", "description": "列出还没覆盖或没做完的资产和事项，带原因。只读", "args": {}},
    {"name": "metrics.brief", "description": "生成一份可以直接用的汇报文字。只读", "args": {"days": {"type": "integer", "minimum": 1, "maximum": 90, "default": 30}, "domain": {"type": "string"}}},
]
CACHE = {"ttlMs": 0, "cacheScope": "private"}  # 2026-07-28 版要求写明，旧版客户端会忽略
VERSIONS = ("2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26")


def register(app, store, settings, need, within, person):
    def days_of(v) -> int:
        if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 90:
            raise Problem(422, "天数要在 1 到 90 之间")
        return v

    @app.get("/api/effect")
    def view(days: int = 30, domain: str = "", user: dict = Depends(need("effect", "view", True))):
        with store.read() as c:
            sc = within(c, user)
            return {"groups": groups(c, sc, days_of(days), domain), "trend": trend(c, sc, days, domain), "domains": [{"id": d["id"], "name": d["name"]} for d in db.all_docs(c, db.domains) if sc.all or d["id"] in sc.domains], "mcp": f"{settings.console_url}/insight/mcp"}

    @app.get("/api/effect/gaps")
    def get_gaps(user: dict = Depends(need("effect", "view", True))):
        with store.read() as c:
            return {"items": gaps(c, within(c, user))}

    async def asker(request: Request) -> dict:
        """经 MCP 网关过来的带子令牌，直接过来的带员工令牌。两种都按这个人现在的角色过滤。"""
        raw = request.headers.get("authorization", "")[7:].strip()
        try:
            head = jwt.get_unverified_header(raw)
        except jwt.PyJWTError:
            head = {}
        if head.get("typ") != "at+jwt":
            return await person(request)
        with store.read() as c:
            keys = {k["kid"]: k for k in [*c.execute(select(db.signing_keys.c.jwk)).scalars(), *c.execute(select(db.sts_keys.c.jwk)).scalars()]}
            try:
                got = jwt.decode(raw, jwt.PyJWK(keys[head.get("kid")]).key, algorithms=["ES256"], audience=f"{settings.console_url}/insight/mcp", issuer=settings.sts_issuer)
            except (KeyError, jwt.PyJWTError) as e:
                raise Problem(401, "子令牌不正确") from e
            uid = got["sub"]
            if not (got.get("act") or got.get("client_id") != uid):
                raise Problem(403, "要由员工发起，Agent 自己不能查")
            p = c.execute(select(db.people).where(db.people.c.id == uid)).first()
            acc = access.resolve(c, uid, list(p.idp_roles or []) if p else [], settings.tenant == "main")
        return {"id": uid, "name": p.name if p else uid, "roles": list(acc.roles), "access": acc}

    @app.post("/insight/mcp")
    async def mcp(request: Request):
        """产品自带的 MCP 服务，给客户自己的 AI 查数字用。建议登记在自己的 MCP 网关下，接入档位选令牌交换。"""
        try:
            body = json.loads(await request.body())
            rid, method, params = body.get("id"), body["method"], body.get("params") or {}
        except (ValueError, KeyError, AttributeError, TypeError):
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "请求格式不正确"}}, 400)
        ok = lambda r: JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", **r}})  # noqa: E731
        if method.startswith("notifications/"):
            return Response(status_code=202)
        if method in ("initialize", "server/discover"):
            want = params.get("protocolVersion")
            return ok({**CACHE, "protocolVersion": want if want in VERSIONS else VERSIONS[0], "supportedVersions": list(VERSIONS), "capabilities": {"tools": {}}, "serverInfo": {"name": "aigs-insight", "version": "1"}})
        if method == "ping":
            return ok({})
        if method == "tools/list":
            return ok({**CACHE, "tools": [{"name": t["name"], "description": t["description"], "inputSchema": {"type": "object", "properties": t["args"]}, "annotations": {"readOnlyHint": True}} for t in TOOLS]})
        if method != "tools/call" or params.get("name") not in {t["name"] for t in TOOLS}:
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "没有这个方法或工具"}}, 404)
        # 有哪些工具谁都能看，登记审核时网关要取清单；查数字才认人
        user = await asker(request)
        if (scope := user["access"].scope("effect", "view")) is False:
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": {"code": -32001, "message": "你的角色看不了效能数据"}}, 403)
        name, args = params["name"], params.get("arguments") or {}
        try:
            days, domain = days_of(args.get("days", 30)), str(args.get("domain") or "")
            with store.write() as c:
                sc = access.Scope(c, scope)
                data = gaps(c, sc) if name == "metrics.gaps" else trend(c, sc, days, domain) if name == "metrics.trend" else groups(c, sc, days, domain)
                admin_event(store, c, user, "effect.ask", name, f"AI 代 {user['name']} 查询效能数据，近 {days} 天")
        except Problem as e:
            return ok({"content": [{"type": "text", "text": str(e)}], "isError": True})
        text = brief(data, days) if name == "metrics.brief" else json.dumps(data, ensure_ascii=False)
        return ok({"content": [{"type": "text", "text": text}], "isError": False})
