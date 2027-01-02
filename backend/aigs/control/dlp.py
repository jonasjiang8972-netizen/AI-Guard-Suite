"""DLP 配置：分级、处置、客户识别库（FR-53，前端 P-20）。整份配置一起改、一起审批；退回观察不审批。"""
import io
import re
import zipfile
from datetime import UTC, datetime, timedelta

from fastapi import Depends, Request
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.engine import Connection

from ..common import now_iso, sha256
from ..policy import dlp as spec
from ..policy.dlp import Dlp, Item
from . import db, nhi, requests
from .service import Problem, admin_event

COLUMNS = ["编号", "名称", "类型", "级别", "方式", "关键词或正则", "应命中的样例", "不该命中的样例"]
TYPE_OF = {v: k for k, v in spec.TYPES.items()}
METHOD_OF = {"关键词": "keyword", "正则": "regex"}
MAX_UPLOAD, MAX_ROWS = 1_000_000, 300
EXAMPLE = [["project-codename", "在研项目代号", "商业机密", "机密", "关键词", "青鸾计划；Project Falcon", "青鸾计划下周评审", "青鸟快递"], ["contract-no", "合同编号", "客户自定义", "敏感", "正则", r"HT-\d{4}-\d{6}", "合同 HT-2027-000123 已归档", "HT-27-1"]]


class SaveIn(BaseModel):
    config: Dlp
    reason: str = Field(min_length=2, max_length=500)


class Reason(BaseModel):
    reason: str = Field(min_length=2, max_length=500)


class TryIn(BaseModel):
    config: Dlp
    text: str = Field(min_length=1, max_length=5000)


def current(c: Connection) -> Dlp | None:
    d = db.get_doc(c, db.settings, "dlp")
    return Dlp.model_construct(**{**d["config"], "items": [Item.model_construct(**x) for x in d["config"]["items"]]}) if d else None


def put(c: Connection, config: Dlp, actor: str, how: str, reason: str):
    d = db.get_doc(c, db.settings, "dlp") or {}
    n = (d.get("config") or {}).get("version", 0) + 1
    doc = {**config.model_dump(), "version": n}
    log = [*(d.get("log") or []), {"version": n, "at": now_iso(), "by": actor, "how": how, "reason": reason, "config": doc}][-50:]
    db.put_doc(c, db.settings, "dlp", {"config": doc, "log": log})


def _acts(d: Dlp, lv: int) -> str:
    return "、".join(spec.ACTIONS[a] for a in d.actions.get(str(lv), [])) or "只记录"


def diff(old: Dlp | None, new: Dlp) -> list[list[str]]:
    """审批单上写改了什么。"""
    name = {"observe": "观察", "alert": "告警", "block": "按处置执行"}
    out = [["模板", spec.TEMPLATES[new.template]["name"] if new.template in spec.TEMPLATES else "自定义"], ["模式", f"{name[old.mode] if old else '没有启用'} → {name[new.mode]}"]]
    for lv in range(1, new.grades + 1):
        a, b = _acts(old, lv) if old and lv <= old.grades else "没有", _acts(new, lv)
        if a != b:
            out.append([f"{spec.LEVELS[new.grades][lv - 1]}级", f"{a} → {b}"])
    moved = [f"{spec.BUILTIN[k][0]}：{spec.LEVELS[new.grades][new.level_of(k) - 1]}" for k in spec.BUILTIN if new.level_of(k) != (old.level_of(k) if old else spec.BUILTIN[k][3])]
    if moved:
        out.append(["改了级别", "；".join(moved)])
    was = {i.id: i for i in old.items} if old else {}
    now = {i.id: i for i in new.items}
    lib = [f"新增 {len(now.keys() - was.keys())}", f"修改 {sum(was[k].model_dump() != now[k].model_dump() for k in was.keys() & now.keys())}", f"删除 {len(was.keys() - now.keys())}"]
    if was or now:
        out.append(["客户识别项", "，".join(lib) + f"，改后共 {len(now)} 条"])
    return out


def _approved(store, c: Connection, ch, actor: dict):
    have = (db.get_doc(c, db.settings, "dlp") or {}).get("config") or {}
    if have.get("version", 0) != ch.payload["base"]:
        raise Problem(409, "提交之后 DLP 配置又变过（可能有人退回了观察），请重新提交")
    put(c, Dlp(**ch.payload["config"]), ch.author_name, f"流程审批，{actor['name']} 通过", ch.reason)


requests.HANDLERS["dlp"] = requests.Handler("DLP 配置", _approved)


# ---------- 导入 ----------

def parse_rows(rows: list[tuple[int, list[str]]], grades: int = 4) -> tuple[list[dict], list[str]]:
    """逐行校验。有问题的写明第几行、为什么，这一行不收，其他行照收。"""
    good, bad, seen = [], [], set()
    for no, cells in rows[:MAX_ROWS]:
        v = dict(zip(COLUMNS, [str(x or "").strip() for x in cells] + [""] * len(COLUMNS), strict=False))
        if missing := [k for k in COLUMNS[:-1] if not v[k]]:
            bad.append(f"第 {no} 行：缺少{'、'.join(missing)}")
            continue
        names = spec.LEVELS[grades]
        if wrong := [f"{k}只能填{'、'.join(ok)}" for k, ok in (("类型", TYPE_OF), ("级别", names), ("方式", METHOD_OF)) if v[k] not in ok]:
            bad.append(f"第 {no} 行：{'；'.join(wrong)}")
            continue
        try:
            method = METHOD_OF[v["方式"]]
            # 正则里可能有分号，只有关键词按分号拆
            values = re.split(r"[;；]\s*", v["关键词或正则"]) if method == "keyword" else [v["关键词或正则"]]
            item = Item(id=v["编号"].lower(), name=v["名称"], type=TYPE_OF[v["类型"]], level=names.index(v["级别"]) + 1, method=method, values=values, hit=v["应命中的样例"], miss=v["不该命中的样例"])
        except ValidationError as e:
            bad.append(f"第 {no} 行：" + "；".join("编号只能用小写字母、数字和连字符" if x["loc"] == ("id",) else x["msg"].removeprefix("Value error, ") for x in e.errors()[:3]))
            continue
        if item.id in seen:
            bad.append(f"第 {no} 行：编号 {item.id} 和前面重复")
            continue
        seen.add(item.id)
        good.append(item.model_dump())
    if len(rows) > MAX_ROWS:
        bad.append(f"一次最多 {MAX_ROWS} 行，后面的 {len(rows) - MAX_ROWS} 行没有读")
    return good, bad


def read_markdown(text: str) -> list[tuple[int, list[str]]]:
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        if not line.strip().startswith("|"):
            continue
        # 表格里的竖线写成 \|
        cells = [x.replace("\x00", "|").strip().strip("`") for x in line.strip().strip("|").replace("\\|", "\x00").split("|")]
        if cells[0] == COLUMNS[0] or set("".join(cells)) <= set("-: "):
            continue
        out.append((no, cells))
    return out


def read_xlsx(raw: bytes) -> list[tuple[int, list[str]]]:
    import openpyxl
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            # 压缩包可能解开后几个 GB
            if sum(i.file_size for i in z.infolist()) > 20_000_000:
                raise Problem(422, "文件解开后太大")
        ws = openpyxl.load_workbook(io.BytesIO(raw), read_only=True, data_only=True).worksheets[0]
        rows = [(n, [str(x if x is not None else "") for x in r[:len(COLUMNS)]]) for n, r in enumerate(ws.iter_rows(values_only=True, max_row=5000, max_col=len(COLUMNS)), 1)]
    except (zipfile.BadZipFile, KeyError, ValueError, OSError, IndexError) as e:
        raise Problem(422, "不是能读的 Excel 文件（.xlsx）") from e
    return [(n, r) for n, r in rows if any(x.strip() for x in r) and r[0].strip() != COLUMNS[0]]


def template(kind: str) -> bytes:
    if kind == "md":
        head = f"| {' | '.join(COLUMNS)} |\n|{' --- |' * len(COLUMNS)}\n"
        return (head + "".join(f"| {' | '.join(x.replace('|', chr(92) + '|') for x in r)} |\n" for r in EXAMPLE)).encode()
    import openpyxl
    from openpyxl.worksheet.datavalidation import DataValidation
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "识别项"
    for r in [COLUMNS, *EXAMPLE]:
        ws.append(r)
    for col, width in zip("ABCDEFGH", (20, 18, 12, 8, 10, 34, 34, 24), strict=True):
        ws.column_dimensions[col].width = width
    for col, ok in (("C", spec.TYPES.values()), ("D", spec.LEVELS[4]), ("E", METHOD_OF)):
        v = DataValidation(type="list", formula1=f'"{",".join(ok)}"', allow_blank=False)
        ws.add_data_validation(v)
        v.add(f"{col}2:{col}{MAX_ROWS + 1}")
    ws.freeze_panes = "A2"
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# ---------- 同一个人累计 ----------

def watch(store, c: Connection, batch: list[dict]):
    """同一个人一天内多次命中，可能在把一份资料拆开发。每天预警一次，不逐条报。"""
    got: dict[tuple, int] = {}
    for e in batch:
        if e.get("user_id") and any(str(h.get("rule_id", "")).startswith("dlp.") and h.get("severity") != "low" for h in e.get("hits") or []):
            k = (e["user_id"][:160], e["ts"][:13])
            got[k] = got.get(k, 0) + 1
    config = current(c) if got else None
    if not config:
        return
    u, since = db.usage_hours, (datetime.now(UTC) - timedelta(hours=23)).isoformat()[:13]
    db.add_many(c, u, ("kind", "id", "hour"), [{"kind": "dlp", "id": k[0], "hour": k[1], "calls": n} for k, n in sorted(got.items())])
    for uid in sorted({k[0] for k in got}):
        n = c.execute(select(func.sum(u.c.calls)).where(u.c.kind == "dlp", u.c.id == uid, u.c.hour >= since)).scalar() or 0
        mark = "dlp-warn|" + sha256(uid)[:32]
        if n >= config.daily_limit and store.get_kv(c, mark) != now_iso()[:10]:
            store.set_kv(c, mark, now_iso()[:10])
            name = next((x.get("user_name") for x in batch if x.get("user_id") == uid), "") or uid
            nhi.notice(store, c, "同一个人多次命中 DLP", uid, f"{name} 24 小时内有 {n} 次请求命中敏感或机密内容，达到预警线 {config.daily_limit} 次。可能在分多次外发同一份资料", "medium", {"user_name": name})


def register(app, store, settings, need, sense):
    """sense：把一段文字交给检测引擎查敏感内容。"""
    @app.get("/api/dlp")
    def view(user: dict = Depends(need("dlp", "view"))):
        ch, h = db.changes, db.rule_hits
        with store.read() as c:
            d = db.get_doc(c, db.settings, "dlp") or {}
            p = c.execute(select(ch).where(ch.c.kind == "dlp", ch.c.status == "pending")).first()
            week = (datetime.now(UTC) - timedelta(days=7)).isoformat()
            hits = dict(c.execute(select(h.c.rule_id, func.count()).where(h.c.ts >= week, h.c.rule_id.like("dlp.%")).group_by(h.c.rule_id)).all())
        level_hits: dict[str, int] = {}
        for k, n in hits.items():
            level_hits[k[-1]] = level_hits.get(k[-1], 0) + n
        return {"config": d.get("config"), "log": [{k: v for k, v in x.items() if k != "config"} for x in reversed(d.get("log") or [])], "pending": {"by": p.author_name, "at": p.created_at} if p else None, "hits": level_hits,
                "builtin": [{"id": k, "name": v[0], "type": v[1], "method": v[2], "level": v[3]} for k, v in spec.BUILTIN.items()], "types": spec.TYPES, "levels": spec.LEVELS, "actions": spec.ACTIONS, "templates": spec.TEMPLATES}

    @app.post("/api/dlp/try")
    async def attempt(body: TryIn, user: dict = Depends(need("dlp", "view"))):
        """拿一段文字试：命中什么、算哪一级、会怎样处置。不存。"""
        from ..policy.evaluate import Ctx, apply_content
        found = await sense(body.text)
        found += [{"category": f"dlp.{i.id}", "label": i.name, "start": a, "end": b, "score": 1.0} for i in body.config.items if i.enabled for a, b in spec.find(i, body.text)]
        rules = [r.model_copy(update={"mode": "block" if r.action != "log" else r.mode}) for r in body.config.rules() if r.checkpoint == "C4"]
        res = apply_content(rules, "C4", Ctx(), [body.text], [{"findings": found}])
        names = {**{k: v[0] for k, v in spec.BUILTIN.items()}, **{f"dlp.{i.id}": i.name for i in body.config.items}}
        return {"hits": [{"level": spec.level_name(h["rule_id"], body.config.grades), "what": [names.get(x, x) for x in h["categories"]], "action": _acts(body.config, int(h["rule_id"][-1]))} for h in res.hits],
                "blocked": res.action == "deny", "text": "" if res.action == "deny" else res.texts[0]}

    @app.post("/api/dlp")
    async def save(body: SaveIn, user: dict = Depends(need("dlp"))):
        # 敏感和机密两级要真的认得出样例，才能提交
        for item in body.config.items:
            if item.enabled and not spec.find(item, item.hit):
                raise Problem(422, f"识别项 {item.id} 认不出自己的样例")
        with store.write() as c:
            old = current(c)
            new = body.config.model_copy(update={"version": old.version if old else 0})
            if old and old.model_dump() == new.model_dump():
                raise Problem(409, "没有改动")
            cid = requests.submit(store, c, "dlp", "dlp", "DLP 配置变更", diff(old, new), {"config": new.model_dump(), "base": old.version if old else 0}, user, body.reason)
        return {"change_id": cid}

    @app.post("/api/dlp/observe")
    def observe(body: Reason, user: dict = Depends(need("observe"))):
        with store.write() as c:
            old = current(c)
            if not old or old.mode == "observe":
                raise Problem(409, "DLP 现在就是观察模式")
            put(c, old.model_copy(update={"mode": "observe"}), user["name"], "一键退回观察", body.reason)
            store.bump(c)
            admin_event(store, c, user, "dlp.observe", "dlp", f"DLP 退回观察：{body.reason}")
        return {"ok": True}

    @app.get("/api/dlp/template.{kind}")
    def sample(kind: str, user: dict = Depends(need("dlp", "view"))):
        from fastapi.responses import Response
        if kind not in ("xlsx", "md"):
            raise Problem(404, "只有 xlsx 和 md 两种模板")
        return Response(template(kind), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" if kind == "xlsx" else "text/markdown; charset=utf-8", headers={"content-disposition": f'attachment; filename="dlp-items.{kind}"'})

    @app.post("/api/dlp/parse")
    async def upload(request: Request, kind: str, grades: int = 4, user: dict = Depends(need("dlp"))):
        """只解析和校验，不保存。页面上确认后和其他改动一起提交审批。"""
        raw = await request.body()
        if len(raw) > MAX_UPLOAD:
            raise Problem(413, "文件不能超过 1 MB")
        if grades not in spec.LEVELS:
            raise Problem(422, "级数只能是 4 或 5")
        try:
            rows = read_xlsx(raw) if kind == "xlsx" else read_markdown(raw.decode("utf-8-sig"))
        except UnicodeDecodeError as e:
            raise Problem(422, "文字编码要用 UTF-8") from e
        good, bad = parse_rows(rows, grades)
        if not rows:
            bad = ["没有读到任何一行。请用下载的模板填写，不要改表头"]
        return {"items": good, "errors": bad}

