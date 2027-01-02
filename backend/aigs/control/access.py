"""谁能看什么、改什么（FR-37、FR-38，架构 §17）。

三层叠加：
  角色分配   人 × 角色 × 范围（资源域）× 有效期。角色来自客户的身份系统；控制台里分配过的角色，以控制台为准
  权限分派   功能清单里每一项，哪些角色、哪些人可以查看和变更
  模块开关   没开通的模块，菜单和接口一并关掉
每次请求现算，改完立即生效。所有接口都从这里取权限，不在接口里写死角色。
"""
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, insert, or_, select, update
from sqlalchemy.engine import Connection

from ..common import now_iso, sha256
from . import db, notify
from .service import Problem, admin_event

OPERATOR, SYSADMIN, SECADMIN, AUDITOR, SUPER, APPROVER = "operator", "sysadmin", "secadmin", "auditor", "superadmin", "approver"
ROLES = {OPERATOR: "操作员", SYSADMIN: "系统管理员", SECADMIN: "安全管理员", AUDITOR: "审计管理员", SUPER: "受限超级管理员", APPROVER: "流程审批人"}
DAILY = (OPERATOR, SYSADMIN, SECADMIN, AUDITOR, APPROVER)
# 可以限定资源域的角色。审批和超管管的是整个平台，没有范围
SCOPABLE = {OPERATOR, SYSADMIN, SECADMIN, AUDITOR}
# 三员分立：审计和超管不能兼任别的，系统管理员和安全管理员不能是同一个人
ALONE, APART = {AUDITOR, SUPER}, {SYSADMIN, SECADMIN}

MODULES = {
    "identity": ("身份与凭据", "身份与令牌页面：非人身份、长期凭据、散落密钥、吊销"),
    "recycle": ("凭据待确认回收", "停用凭据后的核查和确认"),
    "im": ("IM 审批与通知", "流程审批推送到 IM、邮件抄送、提醒负责人"),
    "suggest": ("规则建议", "把告警的处理方式存为规则草稿"),
}


@dataclass(frozen=True)
class Fn:
    """功能清单里的一项。view、edit 是出厂配置；None 表示这一项没有这种操作。"""
    label: str
    view: tuple[str, ...] | None
    edit: tuple[str, ...] | None
    module: str = ""
    # 支持只给一部分资源域。不支持的功能，要全部范围的角色才能用
    scoped: bool = False
    # 制衡用的，超管也不能改
    locked: bool = False
    # 只有集团（主租户）才有
    group: bool = False
    note: str = ""
    # 变更权可以给哪些角色。审计只读，所以默认不含审计
    edit_choices: tuple[str, ...] = (OPERATOR, SYSADMIN, SECADMIN)


FUNCTIONS: dict[str, Fn] = {
    "overview": Fn("总览", DAILY, None, scoped=True),
    "assets": Fn("应用和 Agent 登记、待登记清单", DAILY, (SYSADMIN,), scoped=True),
    "servers": Fn("MCP 服务登记", DAILY, (SYSADMIN, SECADMIN), scoped=True),
    "admission": Fn("MCP 服务和工具审核、冻结和下线 Agent", None, (SECADMIN,), scoped=True),
    "effect": Fn("效能管理：看数字、给 AI 查询", DAILY, None, scoped=True),
    "partners": Fn("外部方登记：合同范围、来源、限流", DAILY, (SYSADMIN,), note="终止合作由安全管理员做，和吊销是同一项权限"),
    "languages": Fn("开关已支持的语言", DAILY, (SYSADMIN,)),
    "languagerule": Fn("没有语言包的语言怎么处理", None, (SECADMIN,)),
    "analysis": Fn("服务商数据分析：只给汇总数字", (AUDITOR, SECADMIN), None, locked=True, note="服务商要有临时授权才能用；客户这边看得到每次算了什么、带走了什么"),
    "playbook": Fn("批量处置时每个动作怎么走", None, (SECADMIN,)),
    "claims": Fn("认领资产、指定负责人", DAILY, (SYSADMIN,), scoped=True),
    "score": Fn("调整风险打分的权重", None, (SECADMIN,), note="改动要走流程审批"),
    "redteam": Fn("红队问题登记和复测", DAILY, (SECADMIN, OPERATOR), scoped=True),
    "domains": Fn("组织与资源域", DAILY, (SYSADMIN,)),
    "alerts": Fn("告警处置", DAILY, (OPERATOR, SECADMIN), scoped=True, note="高风险告警只能由安全管理员处理"),
    "rules": Fn("策略编写、测试台、回退", DAILY, (SECADMIN,), scoped=True, note="规则对全平台生效，只有全部范围的人能改"),
    "observe": Fn("一键退回观察", None, (SECADMIN, SYSADMIN)),
    "dlp": Fn("DLP 分级、处置和识别库", DAILY, (SECADMIN,), note="改动要走流程审批；退回观察不用"),
    "appeals": Fn("误拦申诉", DAILY, (OPERATOR, SECADMIN), scoped=True, note="临时放行要走流程审批"),
    "rollout": Fn("上线向导：走到下一阶段、登记告知", DAILY, (SYSADMIN,)),
    "rollback": Fn("上线阶段一键退回", None, (SYSADMIN, SECADMIN)),
    "vendor": Fn("服务商临时访问：查看记录、提前收回", DAILY, (SYSADMIN, SECADMIN), locked=True),
    "renewal": Fn("批准服务商续期", None, (SECADMIN,), locked=True, note="安全管理员批准后，还要再走一次流程审批"),
    "approval": Fn("流程审批", None, (APPROVER,), locked=True, note="修改人和提交人不能审批自己的变更"),
    "identity": Fn("身份与令牌：登记、导入、核查", DAILY, (SYSADMIN, SECADMIN), module="identity"),
    "revoke": Fn("吊销令牌、停用凭据、对接凭据产品", None, (SECADMIN,), module="identity"),
    "channels": Fn("接入 IM 和邮件", DAILY, (SYSADMIN,), module="im"),
    "routing": Fn("审批顺序和通知设置", None, (SECADMIN,), module="im"),
    "audit": Fn("审计查询（脱敏后）", DAILY, None, scoped=True),
    "export": Fn("导出审计、校验完整性", None, (AUDITOR, SECADMIN), scoped=True, edit_choices=(SYSADMIN, SECADMIN, AUDITOR)),
    "adminlog": Fn("查看管理员操作记录", (AUDITOR,), None, locked=True),
    "masking": Fn("脱敏项：哪些应用保存原文、保存几天", (SECADMIN, AUDITOR), (SECADMIN,)),
    "unmask": Fn("未脱敏数据授权", (SECADMIN, AUDITOR), (SECADMIN, AUDITOR), locked=True, note="安全管理员发起，审计管理员确认"),
    "group": Fn("集团：各租户汇总、新建和停用租户", (SYSADMIN, SECADMIN, AUDITOR, SUPER), (SUPER,), locked=True, group=True, note="只有汇总数字，看不到子公司的明细，也不能改它的策略"),
    "access": Fn("角色分配与权限分派", (SUPER, AUDITOR), (SUPER,), locked=True),
    "commercial": Fn("许可证与模块开关", (SUPER,), (SUPER,), note="变更权固定归受限超级管理员；查看权可以分给指定人员"),
}
VIEW_CHOICES = DAILY


def _default(f: Fn) -> dict:
    return {"view": {"roles": list(f.view or ()), "users": []}, "edit": {"roles": list(f.edit or ()), "users": []}}


def doc(c: Connection, key: str) -> dict:
    return db.get_doc(c, db.settings, key) or {}


def table(c: Connection) -> dict[str, dict]:
    """当前的权限分派。不能改的项和没存过的项用出厂配置。"""
    saved = doc(c, "perms")
    out = {}
    for k, f in FUNCTIONS.items():
        cell = _default(f)
        if not f.locked and k in saved:
            cell |= {a: saved[k][a] for a in ("view", "edit") if getattr(f, a) is not None and a in saved[k]}
        if k == "commercial":  # 超管自己始终看得到、改得了
            cell["edit"] = _default(f)["edit"]
            cell["view"]["roles"] = list(dict.fromkeys([SUPER, *cell["view"]["roles"]]))
        out[k] = cell
    return out


def modules(c: Connection) -> dict[str, bool]:
    saved = doc(c, "commercial").get("modules") or {}
    return {k: bool(saved.get(k, True)) for k in MODULES}


# ---------- 算出一个人现在的权限 ----------

def live(c: Connection, user_id: str):
    t = db.role_assignments
    return c.execute(select(t).where(t.c.user_id == user_id, t.c.revoked_at.is_(None))).all()


def roles_of(c: Connection, user_id: str, idp: list[str], raw: bool = False) -> dict[str, frozenset | None]:
    """raw：不处理冲突，用来在页面上标出来。
    角色 → 范围（None 为全部）。控制台分配过的角色到期后就没有了，不会退回到身份系统给的全部范围。"""
    out: dict[str, frozenset | None] = {r: None for r in idp if r in ROLES}
    rows = live(c, user_id)
    for role in {r.role for r in rows}:
        now = [r for r in rows if r.role == role and (not r.expires_at or r.expires_at > now_iso())]
        out.pop(role, None)
        if now:
            out[role] = None if any(r.domains is None for r in now) else frozenset(d for r in now for d in r.domains)
    if not raw and clash(set(out)):
        # 分配时他还没登录过，不知道他在身份系统里有冲突的角色。以身份系统的为准，控制台多给的不生效
        out = {r: s for r, s in out.items() if r in idp}
    return out


@dataclass
class Access:
    user_id: str
    roles: dict[str, frozenset | None]
    perms: dict[str, dict]
    modules: dict[str, bool]
    group: bool = True
    _cache: dict = field(default_factory=dict)

    def scope(self, fn: str, act: str):
        """False 没有权限；None 全部范围；否则是资源域的集合。"""
        key = (fn, act)
        if key not in self._cache:
            self._cache[key] = self._scope(fn, act)
        return self._cache[key]

    def _scope(self, fn: str, act: str):
        f = FUNCTIONS[fn]
        if f.group and not self.group:
            return False
        if f.module and not self.modules[f.module]:
            return False
        got = []
        # 能改就能看
        for a in ("view", "edit") if act == "view" else ("edit",):
            cell = self.perms[fn][a]
            got += [self.roles[r] for r in cell["roles"] if r in self.roles]
            if self.user_id in cell["users"] and not (a == "edit" and ALONE & set(self.roles)):
                # 指定人员按全部范围算。审计和超管只做自己的事，单独指定也不给变更权
                got.append(None)
        if not got:
            return False
        return None if any(x is None for x in got) else frozenset().union(*got)

    def summary(self) -> dict:
        """给控制台决定显示哪些菜单和按钮。"""
        out = {}
        for k, f in FUNCTIONS.items():
            for act in ("edit", "view"):
                s = self.scope(k, act)
                # 规则的变更对全平台生效，有范围限制的人只能看
                if s is not False and (s is None or f.scoped and not (k == "rules" and act == "edit")):
                    out[k] = act
                    break
        return out


def resolve(c: Connection, user_id: str, idp: list[str], group: bool = True) -> Access:
    return Access(user_id, roles_of(c, user_id, idp), table(c), modules(c), group)


VENDOR = "vendor"


def vendor(c: Connection, user_id: str, perms: dict[str, str], group: bool = False) -> Access:
    """服务商的人：身份系统里给的其他角色、控制台里的分配都不算，只有批下来的那几项。"""
    p = {k: {a: {"roles": [VENDOR] if perms.get(k) == "edit" or perms.get(k) and a == "view" else [], "users": []} for a in ("view", "edit")} for k in FUNCTIONS}
    return Access(user_id, {VENDOR: None}, p, modules(c), group)


def holds(c: Connection, user_id: str, role: str) -> bool:
    """不在请求里时，判断一个人现在还有没有某个角色。身份系统的角色以他最近一次登录时的为准。"""
    p = c.execute(select(db.people).where(db.people.c.id == user_id)).first()
    return role in roles_of(c, user_id, (p.idp_roles or []) if p else [])


def lost(c: Connection, user_id: str, role: str) -> bool:
    """明确知道他没有这个角色了。从没登录过、也没分配过的人说不准，不算。"""
    known = live(c, user_id) or c.execute(select(db.people.c.id).where(db.people.c.id == user_id)).first()
    return bool(known) and not holds(c, user_id, role)


def seen(store, c: Connection, user: dict, idp: list[str]):
    """记下登录过的人，分配角色时好选；身份系统收回角色也靠这里知道。"""
    t = db.people
    v = {"name": user["name"], "idp_roles": sorted(idp), "last_seen": now_iso()}
    if c.execute(update(t).where(t.c.id == user["id"]).values(**v)).rowcount == 0:
        c.execute(insert(t).values(id=user["id"], **v))


# ---------- 范围：只看得到、改得了自己资源域里的东西 ----------

class Scope:
    def __init__(self, c: Connection, domains):
        self.all, self.domains = domains is None, domains or frozenset()
        self.apps, self.agents, self.servers = set(), set(), set()
        if not self.all:
            self.apps = {a["id"] for a in db.all_docs(c, db.apps) if a.get("domain_id") in self.domains}
            self.servers = {s["id"] for s in db.all_docs(c, db.servers) if s.get("domain_id") in self.domains}
            # Agent 没单独填资源域时，跟着所属应用
            self.agents = {a["id"] for a in db.all_docs(c, db.agents) if (a.get("domain_id") in self.domains if a.get("domain_id") else a.get("app_id") in self.apps)}

    def cond(self, t) -> list:
        """事件和告警：应用、Agent 或服务有一个在范围里就算。"""
        return [] if self.all else [or_(t.c.app_id.in_(self.apps), t.c.agent_id.in_(self.agents), t.c.server.in_(self.servers))]

    def has(self, kind: str, doc_id: str) -> bool:
        return self.all or doc_id in getattr(self, kind)

    def allows(self, row: dict) -> bool:
        """一条事件或申诉在不在范围里，和 cond 的口径一样。"""
        return self.all or row.get("app_id") in self.apps or row.get("agent_id") in self.agents or row.get("server") in self.servers

    def need(self, kind: str, doc_id: str):
        # 和不存在时说法一样，不透露别的范围里有什么
        if not self.has(kind, doc_id):
            raise Problem(404, "没有这条记录，或它不在你的范围里")

    def need_domain(self, domain: str):
        if not self.all and domain not in self.domains:
            raise Problem(403, "只能登记到你负责的资源域")

    def rule(self, r: dict) -> bool:
        """不限范围的规则人人可见；限定了对象的，要和自己的范围有交集。"""
        s = r.get("scope") or {}
        named = [(s.get("apps") or [], self.apps), (s.get("agents") or [], self.agents), (s.get("servers") or [], self.servers),
                 ([t.partition("/")[0] for t in s.get("tools") or []], self.servers)]
        used = [(set(x), mine) for x, mine in named if x]
        return self.all or not used or any(x & mine for x, mine in used)


def check_domain(c: Connection, domain: str):
    if domain and not db.get_doc(c, db.domains, domain):
        raise Problem(422, f"资源域 {domain} 没有登记")


# ---------- 受限超级管理员的变更 ----------

def super_event(store, c: Connection, actor: dict, action: str, target: str, detail: str):
    """超管的每次变更都进审计链，并通知审计管理员。"""
    admin_event(store, c, actor, action, target, detail)
    notify.to_role(store, c, AUDITOR, "受限超级管理员做了变更", [["操作人", actor["name"]], ["说明", detail]], "audit/admin")


def clash(roles: set[str]) -> str:
    for r in ALONE & roles:
        if roles - {r}:
            return f"{ROLES[r]}不能兼任其他角色"
    return "系统管理员和安全管理员不能是同一个人" if APART <= roles else ""


def assign(store, c: Connection, actor: dict, v: dict, dry: bool = False, by: str = "") -> str:
    """dry：只检查能不能分配，并返回一句说明，提交申请时用。"""
    uid, role = v["user_id"].strip(), v["role"]
    if uid == actor["id"]:
        raise Problem(403, "不能给自己分配角色，请由另一位受限超级管理员操作")
    if v["domains"] is not None:
        if role not in SCOPABLE:
            raise Problem(422, f"{ROLES[role]}管的是整个平台，不能限定资源域")
        if not v["domains"]:
            raise Problem(422, "请选资源域，或选全部范围")
        for d in v["domains"]:
            check_domain(c, d)
    if v["expires_at"] and v["expires_at"] <= now_iso():
        raise Problem(422, "有效期要晚于现在")
    p = c.execute(select(db.people).where(db.people.c.id == uid)).first()
    if why := clash({*roles_of(c, uid, (p.idp_roles or []) if p else [], raw=True), role}):
        raise Problem(409, why + "。请先收回原来的角色")
    t = db.role_assignments
    if any(r.role == role and r.domains is None and not r.expires_at for r in live(c, uid)):
        raise Problem(409, "他已经长期拥有这个角色的全部范围")
    aid = uuid.uuid4().hex[:12]
    name = p.name if p else v.get("user_name") or uid
    where = "全部范围" if v["domains"] is None else "资源域 " + "、".join(v["domains"])
    text = f"给 {name} 分配{ROLES[role]}（{where}，{'长期' if not v['expires_at'] else '到 ' + v['expires_at'][:16]}）"
    if dry:
        return text
    c.execute(insert(t).values(id=aid, user_id=uid, user_name=name, role=role, domains=v["domains"], expires_at=v["expires_at"], reason=v["reason"],
                               granted_by=actor["id"], granted_name=actor["name"], created_at=now_iso()))
    super_event(store, c, actor, "access.assign", uid, f"{text}：{v['reason']}" + (f"。确认人：{by}" if by else ""))
    return aid


def unassign(store, c: Connection, actor: dict, aid: str, reason: str):
    t = db.role_assignments
    row = c.execute(select(t).where(t.c.id == aid, t.c.revoked_at.is_(None))).first()
    if not row:
        raise Problem(404, "没有这条分配，或已经收回")
    if row.user_id == actor["id"]:
        raise Problem(403, "不能改自己的角色")
    c.execute(update(t).where(t.c.id == aid).values(revoked_at=now_iso(), revoked_name=actor["name"]))
    super_event(store, c, actor, "access.unassign", row.user_id, f"收回 {row.user_name} 的{ROLES[row.role]}：{reason}")


def save_perms(store, c: Connection, actor: dict, fn: str, cells: dict, reason: str, dry: bool = False, by: str = "") -> str:
    f = FUNCTIONS.get(fn)
    if not f:
        raise Problem(404, "没有这项功能")
    if f.locked:
        raise Problem(409, "这一项关系到权限制衡，不能调整")
    new = {}
    for act, cell in cells.items():
        if getattr(f, act) is None or (fn == "commercial" and act == "edit"):
            raise Problem(422, "这一项不能调整" + ("变更权" if act == "edit" else "查看权"))
        allowed = f.edit_choices if act == "edit" else (*VIEW_CHOICES, SUPER) if fn == "commercial" else VIEW_CHOICES
        if bad := set(cell["roles"]) - set(allowed):
            raise Problem(422, f"{'、'.join(ROLES.get(x, x) for x in sorted(bad))}不能有这项{'变更' if act == 'edit' else '查看'}权")
        new[act] = {"roles": [r for r in ROLES if r in cell["roles"]], "users": sorted({u.strip() for u in cell["users"] if u.strip()})}
    saved = doc(c, "perms")
    before = table(c)[fn]
    text = lambda x: "、".join([*(ROLES[r] for r in x["roles"]), *x["users"]]) or "无"  # noqa: E731
    diff = "；".join(f"{'可变更' if a == 'edit' else '可查看'}：{text(before[a])} → {text(x)}" for a, x in new.items() if text(before[a]) != text(x))
    if dry:
        if not diff:
            raise Problem(409, "没有变化")
        return f"调整“{f.label}”的权限。{diff}"
    db.put_doc(c, db.settings, "perms", {**saved, fn: {**saved.get(fn, {}), **new}})
    super_event(store, c, actor, "access.perms", fn, f"{f.label}。{diff or '没有变化'}。原因：{reason}" + (f"。确认人：{by}" if by else ""))
    return ""


# ---------- 给人加权限要第二个人确认 ----------

REQUEST_DAYS = 7


def ask(store, c: Connection, actor: dict, kind: str, payload: dict, summary: str, target: str, reason: str) -> str:
    """受限超级管理员提出，另一位受限超级管理员或审计管理员确认后才生效。一个人不能给任何人加权限，包括通过别人给自己加。"""
    t, rid = db.access_requests, uuid.uuid4().hex[:12]
    c.execute(insert(t).values(id=rid, kind=kind, payload=payload, summary=summary, reason=reason, status="pending", target=target, requested_by=actor["id"], requested_name=actor["name"], created_at=now_iso()))
    admin_event(store, c, actor, "perm.request", target, f"{summary}，等待确认：{reason}", request_id=rid)
    for role in (AUDITOR, SUPER):
        notify.to_role(store, c, role, "有一项权限变更等待确认", [["发起人", actor["name"]], ["内容", summary], ["理由", reason]], "settings/access/requests")
    return rid


def settle(store, c: Connection, rid: str, approve: bool, actor: dict, comment: str, apply) -> dict:
    """apply(row, requester, by)：真正去做这件事，返回要告诉页面的内容。"""
    t = db.access_requests
    row = c.execute(select(t).where(t.c.id == rid)).first()
    if not row:
        raise Problem(404, "没有这条申请")
    if row.status != "pending":
        raise Problem(409, "这条申请已经处理过，或已过期")
    if actor["id"] == row.requested_by and approve:
        raise Problem(403, "发起人不能自己确认，请由另一位受限超级管理员或审计管理员确认")
    if actor["id"] == row.target and approve:
        raise Problem(403, "不能确认给自己的权限")
    c.execute(update(t).where(t.c.id == rid).values(status="approved" if approve else "rejected", decided_by=actor["id"], decided_name=actor["name"], decided_at=now_iso(), comment=comment))
    if not approve:
        admin_event(store, c, actor, "perm.reject", row.target or "", f"{'撤回' if actor['id'] == row.requested_by else '驳回'}：{row.summary}。{comment}", request_id=rid)
        return {"ok": True}
    return {"ok": True, **(apply(row, {"id": row.requested_by, "name": row.requested_name, "roles": [SUPER]}, actor["name"]) or {})}


def lapse(c: Connection):
    t = db.access_requests
    old = (datetime.now(UTC) - timedelta(days=REQUEST_DAYS)).isoformat()
    c.execute(update(t).where(t.c.status == "pending", t.c.created_at < old).values(status="expired", decided_at=now_iso()))


def waiting(c: Connection, user_id: str) -> int:
    t = db.access_requests
    return c.execute(select(func.count()).select_from(t).where(t.c.status == "pending", t.c.requested_by != user_id, or_(t.c.target.is_(None), t.c.target != user_id))).scalar() or 0


def reset_perms(store, c: Connection, actor: dict, reason: str, by: str = ""):
    db.put_doc(c, db.settings, "perms", {})
    super_event(store, c, actor, "access.perms", "", f"全部恢复出厂配置。原因：{reason}" + (f"。确认人：{by}" if by else ""))


def save_commercial(store, c: Connection, actor: dict, licence: dict | None, on: dict[str, bool], reason: str):
    old, before = doc(c, "commercial"), modules(c)
    if bad := set(on) - set(MODULES):
        raise Problem(422, f"没有模块 {'、'.join(sorted(bad))}")
    now = {**before, **on}
    if now["recycle"] and not now["identity"]:
        raise Problem(422, "“凭据待确认回收”要和“身份与凭据”一起开通")
    licence = licence if licence is not None else old.get("licence") or {}
    db.put_doc(c, db.settings, "commercial", {"licence": licence, "modules": now})
    diff = [f"{'开通' if v else '关闭'}{MODULES[k][0]}" for k, v in now.items() if v != before[k]]
    if (old.get("licence") or {}) != licence:
        diff.append("修改许可证信息")
    super_event(store, c, actor, "access.commercial", "", f"{'、'.join(diff) or '没有变化'}。原因：{reason}")


def unread_super_changes(store, c: Connection, user_id: str) -> int:
    e, mark = db.events, int(store.get_kv(c, f"seen-super:{sha256(user_id)[:32]}", "0"))
    return c.execute(select(func.count()).select_from(e).where(e.c.seq > mark, e.c.event_type == "admin", e.c.payload.contains('"action": "access.', autoescape=True))).scalar() or 0


def mark_super_changes(store, c: Connection, user_id: str):
    store.set_kv(c, f"seen-super:{sha256(user_id)[:32]}", str(c.execute(select(func.max(db.events.c.seq))).scalar() or 0))


def expiring(c: Connection, days: int = 7) -> int:
    t = db.role_assignments
    soon = (datetime.now(UTC) + timedelta(days=days)).isoformat()
    return c.execute(select(func.count()).select_from(t).where(t.c.revoked_at.is_(None), t.c.expires_at > now_iso(), t.c.expires_at < soon)).scalar() or 0
