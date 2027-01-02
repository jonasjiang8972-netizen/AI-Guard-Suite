"""场景模板（FR-13）：按应用类型一次配好各检查点的模式和接入设置。

模板只改“这个应用上各条规则用什么模式”和几项接入设置，不改规则内容，所以不用逐条走测试台；整张模板走一次流程审批。
上线阶段仍然管着：还在只观察时，套了模板也不会拦。
"""
from fastapi import Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.engine import Connection

from ..policy.models import App, Rule
from . import db, requests, service
from .service import Problem, admin_event

VERSION = 1
MODES = {"observe": "观察", "alert": "告警", "block": "阻断"}
TEMPLATES = {
    "external": {"name": "对外服务", "about": "客户直接使用的客服、导购。重点防越狱和对外泄露", "fields": {"template": "external", "destination": "customer", "on_failure": "open"},
                 "rules": {"c1.injection": "block", "c1.privilege-claim": "alert", "c1.sensitive": "block", "c3.injection": "block", "c4.secret": "block", "c4.pii-outside": "block", "c4.external-image": "block", "c2.dangerous-args": "block"}},
    "internal": {"name": "内部办公", "about": "员工用的工单、审批、知识库。重点防工具误操作和邮件里的指令", "fields": {"template": "internal", "destination": "employee", "on_failure": "open", "require_user_token": True},
                 "rules": {"c1.injection": "alert", "c1.sensitive": "observe", "c3.injection": "block", "c4.secret": "block", "c4.external-image": "block", "c2.dangerous-args": "block", "c2.tainted-outbound": "block", "c2.default-deny": "block", "c2.call-limit": "alert"}},
    "dev": {"name": "研发", "about": "编码助手。代码里常有像密钥的片段，输入以脱敏为主，重点防执行命令", "fields": {"template": "dev", "destination": "employee", "on_failure": "open"},
            "rules": {"c1.injection": "alert", "c1.sensitive": "block", "c3.injection": "alert", "c4.secret": "alert", "c2.dangerous-args": "block", "c2.default-deny": "block", "c2.loop": "alert"}},
    "saas": {"name": "SaaS 内置 AI", "about": "软件厂商自带的助手，数据会到对方那里。重点防敏感数据出门", "fields": {"template": "saas", "destination": "saas", "on_failure": "closed"},
             "rules": {"c1.injection": "alert", "c1.sensitive": "block", "c4.secret": "block", "c4.pii-outside": "block", "c4.external-image": "block", "c4.file-metadata": "block"}},
}
FIELD = {"template": "应用类型", "destination": "输出去向", "on_failure": "检测不可用时", "require_user_token": "必须带员工令牌"}
SHOW = {"open": "放行并记录", "closed": "拒绝", True: "是", False: "否", "customer": "外部客户", "employee": "内部员工", "saas": "第三方 SaaS", **{k: v["name"] for k, v in TEMPLATES.items()}}


class Pick(BaseModel):
    app_id: str = Field(max_length=64)
    template: str


class Apply(Pick):
    reason: str = Field(min_length=2, max_length=500)


def _mode(rule: Rule, app_id: str) -> str:
    return next((o.mode for o in rule.overrides if o.apps == [app_id]), rule.mode)


def diff(c: Connection, app_id: str, name: str) -> dict:
    if name not in TEMPLATES:
        raise Problem(422, "没有这张模板")
    app = db.get_doc(c, db.apps, app_id)
    if not app:
        raise Problem(404, "没有这个应用")
    t, rules = TEMPLATES[name], {r.id: r for r in service.active_rules(c)}
    return {"rules": [{"id": k, "name": rules[k].name, "from": _mode(rules[k], app_id), "to": m} for k, m in t["rules"].items() if k in rules and _mode(rules[k], app_id) != m],
            "fields": [{"id": k, "name": FIELD[k], "from": SHOW.get(app.get(k), str(app.get(k))), "to": SHOW.get(v, str(v)), "value": v} for k, v in t["fields"].items() if app.get(k) != v],
            "missing": [k for k in t["rules"] if k not in rules]}


def busy(c: Connection, d: dict) -> str:
    """要改的规则里，有没有一版修改还没走完。"""
    for x in d["rules"]:
        row = c.execute(select(db.rules).where(db.rules.c.id == x["id"])).first()
        if row.latest_version != row.active_version and service.get_version(c, x["id"], row.latest_version).stage in ("draft", "tested", "shadow", "submitted"):
            return f"规则“{x['name']}”有一版修改还没走完，先处理完再套模板"
    return ""


def _approved(store, c: Connection, ch, actor: dict):
    """以现在生效的版本为底，只换这个应用的模式。提交之后规则又改过的，改动保留。"""
    p, who = ch.payload, {"id": ch.author, "name": ch.author_name, "roles": []}
    d = diff(c, p["app_id"], p["template"])
    label = TEMPLATES[p["template"]]["name"]
    rules = {r.id: r for r in service.active_rules(c)}
    if why := busy(c, d):
        raise Problem(409, why)
    for x in d["rules"]:
        r = rules[x["id"]]
        rest = [o for o in r.overrides if o.apps != [p["app_id"]]]
        new = Rule(**{**r.model_dump(), "version": 0, "overrides": [{"apps": [p["app_id"]], "mode": x["to"]}, *[o.model_dump() for o in rest]]})
        service.add_version(store, c, new, who, "场景模板", f"{p['app_id']} 套用“{label}”模板：{ch.reason}", activate_as="template", approved_by=actor["id"])
    app = db.get_doc(c, db.apps, p["app_id"])
    db.put_doc(c, db.apps, p["app_id"], App(**{**app, **{x["id"]: x["value"] for x in d["fields"]}}).model_dump())
    db.put_doc(c, db.settings, "templates", {**(db.get_doc(c, db.settings, "templates") or {}), p["app_id"]: {"template": p["template"], "version": VERSION, "by": ch.author_name, "approved_by": actor["name"], "change_id": ch.id, "at": service.now_iso()}})
    store.bump(c)
    admin_event(store, c, who, "template.apply", p["app_id"], f"套用“{label}”模板：改了 {len(d['rules'])} 条规则的模式、{len(d['fields'])} 项设置", change_id=ch.id)


requests.HANDLERS["template"] = requests.Handler("套用场景模板", _approved)


def steps(c: Connection, a: dict, used: set[str], agents: list[dict], grants: list[Rule], done: dict) -> list[dict]:
    """新应用接入到哪一步了。"""
    mine = [x for x in agents if x.get("app_id") == a["id"] and x["status"] == "active"]
    out = [("登记负责人和资源域", bool(a.get("owner") and a.get("domain_id"))), ("填模型地址", bool(a.get("upstream_base_url"))), ("生成网关 key", bool(a.get("key_hash"))), ("套用场景模板", a["id"] in done),
           ("登记 Agent", bool(mine)), ("给 Agent 授权工具", any(set(r.scope.agents) & {x["id"] for x in mine} or not r.scope.agents and not r.scope.apps for r in grants) if mine else False), ("有流量经过网关", a["id"] in used)]
    return [{"text": t, "ok": ok} for t, ok in out]


def register(app, store, settings, need, within):
    @app.get("/api/templates")
    def view(user: dict = Depends(need("rules", "view", True))):
        with store.read() as c:
            sc, done = within(c, user), db.get_doc(c, db.settings, "templates") or {}
            d, agents = db.event_daily, db.all_docs(c, db.agents)
            used = set(c.execute(select(d.c.app_id).distinct()).scalars())
            rules = service.active_rules(c)
            names, grants = {r.id: r.name for r in rules}, [r for r in rules if r.kind == "tool_grant"]
            waiting = {ch.payload["app_id"] for ch in c.execute(select(db.changes).where(db.changes.c.kind == "template", db.changes.c.status == "pending"))}
            return {"templates": [{"id": k, **{x: t[x] for x in ("name", "about")}, "version": VERSION, "rules": [{"name": names.get(r, r), "mode": m} for r, m in t["rules"].items()], "fields": [[FIELD[f], SHOW.get(v, str(v))] for f, v in t["fields"].items()]} for k, t in TEMPLATES.items()],
                    "apps": [{"id": a["id"], "name": a["name"], "type": a.get("template"), "used": done.get(a["id"]), "waiting": a["id"] in waiting, "steps": steps(c, a, used, agents, grants, done)} for a in db.all_docs(c, db.apps) if sc.has("apps", a["id"])]}

    @app.post("/api/templates/preview")
    def preview(body: Pick, user: dict = Depends(need("rules"))):
        with store.read() as c:
            return diff(c, body.app_id, body.template)

    @app.post("/api/templates/apply")
    def apply(body: Apply, user: dict = Depends(need("rules"))):
        with store.write() as c:
            d = diff(c, body.app_id, body.template)
            if not d["rules"] and not d["fields"]:
                raise Problem(409, "这个应用已经和模板一样")
            if any(ch.payload["app_id"] == body.app_id for ch in c.execute(select(db.changes).where(db.changes.c.kind == "template", db.changes.c.status == "pending"))):
                raise Problem(409, "这个应用已经有一张模板在等审批")
            if why := busy(c, d):
                raise Problem(409, why)
            facts = [["应用", body.app_id], ["模板", TEMPLATES[body.template]["name"]], ["规则的模式", "；".join(f"{x['name']}：{MODES[x['from']]}→{MODES[x['to']]}" for x in d["rules"]) or "不变"], ["接入设置", "；".join(f"{x['name']}：{x['from']}→{x['to']}" for x in d["fields"]) or "不变"]]
            return {"change_id": requests.submit(store, c, "template", body.app_id, f"{body.app_id} 套用“{TEMPLATES[body.template]['name']}”模板", facts, {"app_id": body.app_id, "template": body.template}, user, body.reason)}
