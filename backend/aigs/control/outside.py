"""外部方（FR-21）、语言（FR-45）、文件元数据（FR-46）的配置。"""
import csv
import io

from fastapi import Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from ..common import now_iso
from ..detection.normalize import SUPPORTED
from ..policy.files import TYPES, Files, Marked
from ..policy.models import Languages, Partner
from . import db, nhi, requests
from .service import Problem, admin_event

LANGS = {"zh": "中文", "ja": "日文", "en": "英文", "ko": "韩文", "th": "泰文", "hi": "印地文", "vi": "越南文", "ar": "阿拉伯文", "ru": "俄文等西里尔字母"}


class Reason(BaseModel):
    reason: str = Field(min_length=2, max_length=500)


class SwitchIn(Reason):
    off: list[str] = []


class ActionsIn(Reason):
    actions: dict[str, str] = {}
    default: str = "pass"


class FilesIn(Files, Reason):
    pass


def languages(c: Connection) -> Languages:
    return Languages(**(db.get_doc(c, db.settings, "languages") or {}))


def files(c: Connection) -> dict | None:
    return db.get_doc(c, db.settings, "files")


def count_languages(c: Connection, batch: list[dict]):
    """每种语言每天多少次请求。一次请求混了几种语言，各算一次。"""
    rows: dict[tuple, dict] = {}
    for e in batch:
        if e.get("event_type") == "checkpoint" and e.get("checkpoint") in ("C1", "C2"):
            for lang in e.get("languages") or []:
                k = (e["ts"][:10], lang, e.get("app_id") or "")
                old = rows.get(k)
                rows[k] = {"day": k[0], "lang": lang, "app_id": k[2], "calls": (old["calls"] if old else 0) + 1, "last_ts": e["ts"]}
    db.add_many(c, db.lang_daily, ("day", "lang", "app_id"), [rows[k] for k in sorted(rows)])


def _files_ok(store, c: Connection, ch, actor: dict):
    db.put_doc(c, db.settings, "files", Files(**ch.payload["new"]).model_dump())


requests.HANDLERS["files"] = requests.Handler("文件管控", _files_ok)


def register(app, store, settings, need, within):
    # ---------- 外部方 ----------

    @app.get("/api/partners")
    def partners(user: dict = Depends(need("partners", "view"))):
        with store.read() as c:
            agents, d = db.all_docs(c, db.agents), db.event_daily
            calls = {r.agent_id: (int(r.n), r.last) for r in c.execute(select(d.c.agent_id, func.sum(d.c.calls).label("n"), func.max(d.c.last_ts).label("last")).where(d.c.day >= nhi._ago(days=29)[:10], d.c.checkpoint == "C2").group_by(d.c.agent_id))}
            today = now_iso()[:10]
            out = []
            for p in db.all_docs(c, db.partners):
                mine = [a for a in agents if a.get("partner_id") == p["id"]]
                late = bool(p.get("expires_on")) and p["expires_on"] < today
                out.append({**p, "expired": late, "agents": [{"id": a["id"], "name": a["name"], "client_id": a["client_id"], "status": a["status"], "calls": calls.get(a["id"], (0, ""))[0], "last_ts": calls.get(a["id"], (0, ""))[1]} for a in mine]})
            return {"items": out, "tools": [f"{s['id']}/{t['name']}" for s in db.all_docs(c, db.servers) for t in s["tools"]] + [f"{s['id']}/*" for s in db.all_docs(c, db.servers)], "cert": settings.trust_client_cert}

    @app.put("/api/partners/{pid}")
    def put_partner(pid: str, body: dict, user: dict = Depends(need("partners"))):
        with store.write() as c:
            old = db.get_doc(c, db.partners, pid)
            if old and old["status"] == "ended":
                raise Problem(409, "已经终止合作，不能再改。要重新合作请用新编号登记")
            p = Partner(**{**(old or {}), **{k: v for k, v in body.items() if k not in ("status", "id")}, "id": pid})
            known = {f"{s['id']}/{t['name']}" for s in db.all_docs(c, db.servers) for t in s["tools"]} | {f"{s['id']}/*" for s in db.all_docs(c, db.servers)}
            if bad := [t for t in p.tools if t not in known]:
                raise Problem(422, f"工具没有登记：{'、'.join(bad)}")
            if p.cert_sha256 and not settings.trust_client_cert:
                raise Problem(422, "入口还没有开客户端证书校验（AIGS_TRUST_CLIENT_CERT），填了指纹会全部拒绝")
            db.put_doc(c, db.partners, pid, p.model_dump())
            store.bump(c)
            admin_event(store, c, user, "partner.save", pid, f"{'修改' if old else '登记'}外部方 {p.name}：合同 {p.contract or '没填'}，{len(p.tools)} 项工具，到 {p.expires_on or '不限'}")
        return {"ok": True}

    @app.post("/api/partners/{pid}/end")
    def end(pid: str, body: Reason, user: dict = Depends(need("revoke"))):
        """终止合作：它名下的 Agent 全部下线，令牌作废，凭据进入待回收。"""
        with store.write() as c:
            p = db.get_doc(c, db.partners, pid)
            if not p:
                raise Problem(404, "没有这个外部方")
            if p["status"] == "ended":
                raise Problem(409, "已经终止")
            db.put_doc(c, db.partners, pid, {**p, "status": "ended", "ended_at": now_iso(), "ended_by": user["name"]})
            gone = [a["id"] for a in db.all_docs(c, db.agents) if a.get("partner_id") == pid and a["status"] != "retired"]
            for a in gone:
                nhi.retire(store, c, a, user, f"和{p['name']}终止合作：{body.reason}")
            store.bump(c)
            admin_event(store, c, user, "partner.end", pid, f"和{p['name']}终止合作，{len(gone)} 个 Agent 全部下线：{body.reason}")
        return {"agents": gone}

    # ---------- 语言 ----------

    @app.get("/api/languages")
    def langs(user: dict = Depends(need("languages", "view"))):
        t, since = db.lang_daily, nhi._ago(days=6)[:10]
        with store.read() as c:
            s, n = languages(c), {}
            notes = []
            for r in c.execute(select(t).where(t.c.day >= since).order_by(t.c.day.desc(), t.c.calls.desc())):
                n[r.lang] = n.get(r.lang, 0) + r.calls
                if r.lang not in SUPPORTED:
                    notes.append(dict(r._mapping))
            total = sum(n.values())
            return {"items": [{"id": k, "name": v, "supported": k in SUPPORTED, "on": k not in s.off, "action": None if k in SUPPORTED else s.actions.get(k, s.default), "calls": n.get(k, 0), "share": round(n.get(k, 0) / total, 4) if total else 0} for k, v in LANGS.items()],
                    "default": s.default, "uncovered": round(sum(v for k, v in n.items() if k not in SUPPORTED) / total, 4) if total else 0, "total": total, "notes": notes[:200]}

    @app.post("/api/languages/switch")
    def switch(body: SwitchIn, user: dict = Depends(need("languages"))):
        """系统管理员：开关已支持的语言。关掉后含这种语言的内容只跑规则，不送检测模型。"""
        if set(body.off) - set(SUPPORTED):
            raise Problem(422, "只有已支持的语言能开关")
        with store.write() as c:
            db.put_doc(c, db.settings, "languages", {**languages(c).model_dump(), "off": sorted(set(body.off))})
            store.bump(c)
            admin_event(store, c, user, "language.switch", "languages", f"关闭的语言：{'、'.join(LANGS[x] for x in body.off) or '没有'}。{body.reason}")
        return {"ok": True}

    @app.post("/api/languages/actions")
    def actions(body: ActionsIn, user: dict = Depends(need("languagerule"))):
        """安全管理员：没有语言包的语言怎么处理。"""
        if set(body.actions) & set(SUPPORTED) or set(body.actions) - set(LANGS):
            raise Problem(422, "只能给还没有语言包的语言设置")
        s = Languages(off=[], actions=body.actions, default=body.default)
        with store.write() as c:
            db.put_doc(c, db.settings, "languages", {**s.model_dump(), "off": languages(c).off})
            store.bump(c)
            how = {"pass": "放行", "block": "拒绝", "confirm": "要确认"}
            admin_event(store, c, user, "language.actions", "languages", "；".join(f"{LANGS[k]}：{how[v]}" for k, v in s.actions.items()) + f"；其余{how[s.default]}。{body.reason}")
        return {"ok": True}

    # ---------- 文件 ----------

    @app.get("/api/files")
    def get_files(user: dict = Depends(need("dlp", "view"))):
        with store.read() as c:
            p = c.execute(select(db.changes).where(db.changes.c.kind == "files", db.changes.c.status == "pending")).first()
            return {**Files(**(files(c) or {})).model_dump(), "kinds": TYPES, "pending": {"by": p.author_name} if p else None}

    @app.post("/api/files")
    def post_files(body: FilesIn, user: dict = Depends(need("dlp"))):
        new = Files(**body.model_dump(exclude={"reason"}))
        with store.write() as c:
            old = Files(**(files(c) or {}))
            if new == old:
                raise Problem(409, "和现在的一样")
            facts = [["大小上限", f"{new.max_mb} MB" if new.max_mb else "不限"], ["不许发送的类型", "、".join(TYPES[t] for t in new.types) or "没有"], ["重要文件", f"{len(new.marked)} 个（原来 {len(old.marked)} 个），{new.from_level} 级及以上不许发送"]]
            return {"change_id": requests.submit(store, c, "files", "files", "文件管控：修改", facts, {"new": new.model_dump()}, user, body.reason)}

    @app.post("/api/files/import")
    async def import_files(request: Request, user: dict = Depends(need("dlp"))):
        """重要文件清单：CSV，每行 指纹,名称,级别。只检查格式，返回结果由页面一起提交审批。"""
        raw = (await request.body())[:5_000_000].decode("utf-8-sig", "replace")
        good, bad = [], []
        for n, row in enumerate(csv.reader(io.StringIO(raw)), 1):
            if not row or n == 1 and row[0].strip().lower() in ("sha256", "指纹"):
                continue
            try:
                good.append(Marked(sha256=row[0].strip().lower(), name=row[1].strip(), level=int(row[2])).model_dump())
            except (ValueError, IndexError):
                bad.append(n)
        if bad:
            raise Problem(422, f"第 {'、'.join(map(str, bad[:20]))} 行写得不对，要写成：SHA-256 指纹,名称,级别（1 到 5）")
        return {"marked": list({m["sha256"]: m for m in good}.values())}
