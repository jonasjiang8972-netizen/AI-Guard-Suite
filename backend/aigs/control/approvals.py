"""流程审批的收发：把待发队列送出去，校验 IM 回调并执行结果，超时升级，IM 不可用时降级（FR-51，架构 §28）。"""
import asyncio
import hmac
import logging
import time

import httpx
from sqlalchemy import insert, select, update
from starlette.concurrency import run_in_threadpool

from ..common import now_iso
from ..credentials import CredentialError
from ..detection.masking import mask
from ..im import ADAPTERS, Adapter, BadCallback, Callback, Card, Channel, Click, ImError, Reply
from ..mail import Mailer, MailError
from . import access, db, nhi, notify, service
from .service import Problem

log = logging.getLogger("aigs.approvals")
logging.getLogger("httpx").setLevel(logging.WARNING)  # 企业微信把密钥放在地址参数里，不能进日志

# 测试卡片多久内点才算数：审批人角色是发卡片时确认的，隔久了可能已经收回
TEST_MINUTES = 30
# 失败后隔多久重试；用完就降级
RETRY = (5, 20)
UNCHECKED = "（没能检查其中有没有敏感内容，请到控制台查看）"


def record_state(c, cid: str, **v):
    t = db.channel_state
    if c.execute(update(t).where(t.c.id == cid).values(**v)).rowcount == 0:
        c.execute(insert(t).values(**{"bad_count": 0, **v, "id": cid}))


def void_tests(c, channel: str, user_id: str = ""):
    """作废还没点的测试卡片：重发、解除绑定、换了通道配置之后，旧卡片不能再用来绑定。"""
    t = db.deliveries
    cond = [t.c.kind == "test", t.c.channel == channel, t.c.result.is_(None)] + ([t.c.user_id == user_id] if user_id else [])
    c.execute(update(t).where(*cond).values(result="已作废"))


def expire(store, c):
    """超时：推给下一个人；没有下一个人就按驳回处理。"""
    t, ch = db.approvals, db.changes
    for row in c.execute(select(t).join(ch, ch.c.id == t.c.id).where(ch.c.status == "pending", t.c.deadline.is_not(None), t.c.deadline < now_iso())).all():
        if not notify.advance(store, c, row.id):
            service.timeout_change(store, c, row.id)
            notify.event(store, c, "timeout", row.route["target"], "全部审批人都没有在时限内处理，按驳回处理", change_id=row.id)


class ActiveOnly:
    """在登记库里停用（待回收）的凭据，通知通道也立即不再取用。"""

    def __init__(self, store, credentials):
        self.store, self.credentials = store, credentials

    async def get(self, ref: str) -> str:
        t = db.credentials
        with self.store.read() as c:
            if c.execute(select(t.c.id).where(t.c.ref == ref, t.c.status != "active")).first():
                raise CredentialError(f"凭据引用 {ref} 已停用")
        return await self.credentials.get(ref)


class Hub:
    def __init__(self, store: db.Store, settings, credentials, detect, transport=None):
        """detect：把文字交给检测引擎，返回敏感片段。"""
        self.store, self.settings, self.detect, self.transport = store, settings, detect, transport
        self.credentials = ActiveOnly(store, credentials)
        self.mailer = Mailer(settings, self.credentials)
        self.adapters: dict[str, Adapter] = {}
        self.bad: dict[tuple, list] = {}
        self._later: set[asyncio.Task] = set()

    # ---------- 通道 ----------

    def adapter(self, cid: str) -> Adapter | None:
        with self.store.read() as c:
            doc = db.get_doc(c, db.im_channels, cid)
        if not doc:
            self.adapters.pop(cid, None)
            return None
        ch = Channel(**doc)
        if cid not in self.adapters or self.adapters[cid].ch != ch:
            self.adapters[cid] = ADAPTERS[ch.kind](ch, self.credentials, self.transport)
        return self.adapters[cid]

    async def aclose(self):
        for a in self.adapters.values():
            await a.aclose()
        self.adapters = {}

    def _down(self, c, cid: str, name: str, error: str):
        """从正常变成中断时提醒一次。"""
        old = c.execute(select(db.channel_state.c.status).where(db.channel_state.c.id == cid)).scalar()
        record_state(c, cid, status="down", error=error[:300], checked_at=now_iso())
        if old != "down":
            notify.event(self.store, c, "channel.down", name, error)
            route = db.get_doc(c, db.notify_routes, notify.RULE_CHANGE) or {}
            then = "。流程审批改用邮件和控制台待办" if route.get("enabled") and route["channel"] == cid else ""
            nhi.notice(self.store, c, "通知通道不可用", name, f"{name} 推送失败：{error}{then}", "high", not_via=cid)

    def _up(self, c, cid: str, name: str):
        old = c.execute(select(db.channel_state.c.status).where(db.channel_state.c.id == cid)).scalar()
        record_state(c, cid, status="ok", error="", checked_at=now_iso())
        if old == "down":
            notify.event(self.store, c, "channel.up", name, "通道恢复正常")

    async def check(self, cid: str) -> str:
        """连一下试试。返回空串表示正常。"""
        ad = self.adapter(cid)
        if not ad:
            raise Problem(404, "没有这个通道")
        error = ""
        try:
            await ad.check()
        except ImError as e:
            error = str(e)
        with self.store.write() as c:
            self._down(c, cid, ad.ch.name, error) if error else self._up(c, cid, ad.ch.name)
        return error

    async def check_all(self):
        with self.store.read() as c:
            ids = [d["id"] for d in db.all_docs(c, db.im_channels)]
        for cid in ids:
            try:
                await self.check(cid)
            except Problem:
                pass  # 刚被删掉

    # ---------- 发送 ----------

    async def step(self) -> int:
        """发一批到时间的。"""
        t = db.deliveries
        with self.store.read() as c:
            rows = c.execute(select(t).where(t.c.status == "queued", t.c.kind != "test", t.c.next_at <= now_iso()).order_by(t.c.created_at).limit(20)).all()
        await asyncio.gather(*(self.send(r) for r in rows))
        return len(rows)

    async def _clean(self, facts: list) -> list:
        """IM 和邮件都在平台之外，发出去之前先脱敏。检测引擎不可用时不带正文，只留链接。"""
        try:
            found = await self.detect([v for _, v in facts])
        except httpx.HTTPError:
            return [[k, v if k in ("发起人", "级别") else UNCHECKED] for k, v in facts]
        out = []
        for (k, v), fs in zip(facts, found, strict=True):
            for f in sorted(fs, key=lambda f: -f["start"]):
                v = v[:f["start"]] + mask(f["category"], v[f["start"]:f["end"]]) + v[f["end"]:]
            out.append([k, v[:600]])
        return out

    async def send(self, r) -> str:
        """发一条，返回空串表示成功。"""
        if r.approval_id and not self._open(r.approval_id):
            self._done(r.id, status="cancelled")
            return ""
        if not r.payload.get("clean"):
            r.payload.update(facts=await self._clean(r.payload["facts"]), clean=True)
        ad, error = None, ""
        try:
            if r.kind == "mail":
                await self.mailer.send(r.to, f"[AI Guard Suite] {r.payload['title']}", self._text(r.payload, bool(r.approval_id)))
                mid = ""
            else:
                ad = self.adapter(r.channel)
                if not ad:
                    raise ImError("通道已删除")
                mid = await ad.push(self._card(r, ad.ch), r.to[0])
        except (ImError, MailError) as e:
            error = str(e)
        except Exception as e:  # 对方返回的内容不合预期，也按失败算，不能让队列停住
            log.exception("发送出错")
            error = f"发送出错（{type(e).__name__}）"
        if not error:
            with self.store.write() as c:
                c.execute(update(db.deliveries).where(db.deliveries.c.id == r.id).values(status="sent", sent_at=now_iso(), message_id=mid[:200], payload=r.payload, error=""))
                self._up(c, r.channel or "mail", ad.ch.name if ad else "邮件")
                if r.approval_id:
                    how = f"推送给{r.level} {r.user_name}（{ad.ch.name}）" if ad else f"{r.level}邮件已发出，共 {len(r.to)} 人"
                    notify.event(self.store, c, "push", self._target(c, r.approval_id), how, change_id=r.approval_id, delivery_id=r.id)
            return ""
        if ad:
            ad.forget()
        if r.kind == "test" or r.attempts >= len(RETRY):
            self._failed(r, error, ad.ch.name if ad else "邮件" if r.kind == "mail" else r.channel)
        else:
            self._done(r.id, attempts=r.attempts + 1, next_at=notify.later(seconds=RETRY[r.attempts]), error=error[:300], payload=r.payload)
        return error

    def _done(self, did: str, **v):
        with self.store.write() as c:
            c.execute(update(db.deliveries).where(db.deliveries.c.id == did).values(**v))

    def _failed(self, r, error: str, name: str):
        with self.store.write() as c:
            c.execute(update(db.deliveries).where(db.deliveries.c.id == r.id).values(status="failed", error=error[:300], attempts=r.attempts + 1))
            if r.kind != "test":  # 试发失败多半是收件人填错，不代表通道中断
                self._down(c, r.channel or "mail", name, error)
            if r.kind == "card":
                target = self._target(c, r.approval_id)
                c.execute(update(db.approvals).where(db.approvals.c.id == r.approval_id).values(degraded=error[:300]))
                email = notify.email_of(notify.person(c, r.user_id)) if self.settings.smtp_host else ""
                notify.event(self.store, c, "degrade", target, f"推送给 {r.user_name} 失败：{error}。改为{'邮件加' if email else ''}控制台待办", change_id=r.approval_id)
                if email:
                    notify.queue(c, "mail", "", [email], r.payload["title"], r.payload["facts"], r.payload["path"], approval_id=r.approval_id, level=r.level)

    def _open(self, change_id: str) -> bool:
        with self.store.read() as c:
            return c.execute(select(db.changes.c.status).where(db.changes.c.id == change_id)).scalar() == "pending"

    @staticmethod
    def _target(c, change_id: str) -> str:
        return (c.execute(select(db.approvals.c.route).where(db.approvals.c.id == change_id)).scalar() or {}).get("target", "")

    def _card(self, r, ch: Channel | None) -> Card:
        p = r.payload
        with_buttons = r.kind in ("card", "test") and ch is not None and ch.mode == "card"
        if r.kind == "card" and with_buttons:
            # 没有在 IM 里验证过的账号只收链接，不给按钮
            with self.store.read() as c:
                b = notify.binding(c, r.channel, r.user_id)
            with_buttons = bool(b and b.proven and b.im_user == r.to[0])
        return Card(p["title"], [tuple(f) for f in p["facts"]], notify.link(self.store, p["path"]), notify.token(self.store, r.id) if with_buttons else "", r.kind == "test")

    def _text(self, p: dict, approval: bool) -> str:
        link = notify.link(self.store, p["path"])
        return "\n".join([p["title"], "", *(f"{k}：{v}" for k, v in p["facts"]), "", f"到控制台处理：{link}" if link else "请登录控制台处理。", "",
                          "这封邮件只做通知，回复邮件不能审批。" if approval else "这封邮件由系统自动发出，请不要回复。"])

    # ---------- 试发和绑定 ----------

    async def test(self, cid: str, im_user: str, user: dict, approver: bool) -> dict:
        """给自己发一张卡片。在 IM 里点一下，就同时证明了回调能用、这个 IM 账号是本人的。"""
        ad = self.adapter(cid)
        if not ad:
            raise Problem(404, "没有这个通道")
        im_user = im_user.strip()
        t = db.deliveries
        with self.store.write() as c:
            void_tests(c, cid, user["id"])
            b = db.bindings
            if taken := c.execute(select(b.c.user_name).where(b.c.channel == cid, b.c.im_user == im_user, b.c.user_id != user["id"])).scalar():
                raise Problem(409, f"这个 IM 账号已经绑定给 {taken}")
            did = notify.queue(c, "test", cid, [im_user], "测试卡片", [["发起人", user["name"]], ["说明", "收到就说明推送正常" + ("，请点“收到”完成绑定" if ad.ch.mode == "card" else "")]], "settings/approval",
                               user_id=user["id"], user_name=user["name"], level="approver" if approver else "")
            row = c.execute(select(t).where(t.c.id == did)).first()
        if error := await self.send(row):
            raise Problem(502, error)
        if ad.ch.mode == "link":
            # 链接方式的决定都在控制台做，这里的账号只当收件地址用
            with self.store.write() as c:
                self._bind(c, row, proven=False)
        return {"id": did, "mode": ad.ch.mode}

    def _bind(self, c, r, proven: bool):
        t, cond = db.bindings, (db.bindings.c.channel == r.channel, db.bindings.c.user_id == r.user_id)
        v = {"user_name": r.user_name, "im_user": r.to[0], "approver": r.level == "approver", "proven": proven, "bound_at": now_iso()}
        if c.execute(update(t).where(*cond).values(**v)).rowcount == 0:
            c.execute(insert(t).values(channel=r.channel, user_id=r.user_id, **v))
        notify.event(self.store, c, "bind", r.user_name, f"绑定 IM 账号 {r.to[0]}（通道 {r.channel}{'，本人已在 IM 里确认' if proven else '，只用来收链接'}）", {"id": r.user_id, "name": r.user_name})

    # ---------- 回调 ----------

    async def callback(self, cid: str, cb: Callback) -> Reply:
        ad = self.adapter(cid)
        if not ad:
            return Reply({"detail": "没有这个通道"}, status=404)
        try:
            got = await ad.parse(cb)
            if isinstance(got, Reply):
                return got
            with self.store.read() as c:
                if not access.modules(c)["im"]:
                    raise BadCallback("IM 审批模块没有开通")
            if ad.ch.mode != "card":
                raise BadCallback("这个通道设成了链接方式，不接受卡片回调")
            text, ok, payload = await run_in_threadpool(self._click, ad.ch, got)
        except BadCallback as e:
            self._reject(ad.ch, str(e))
            return Reply({"detail": "回调没有通过校验"}, status=401)
        except ImError as e:
            log.warning("回调无法校验：%s", e)
            return Reply({"detail": "暂时无法校验"}, status=503)
        if payload:
            got.extra["card"] = Card(payload["title"], [tuple(f) for f in payload["facts"]], notify.link(self.store, payload["path"]))

            async def after():
                try:
                    await ad.after(got, text)
                except ImError as e:
                    log.warning("更新卡片失败：%s", e)
            task = asyncio.create_task(after())
            self._later.add(task)
            task.add_done_callback(self._later.discard)
        return ad.answer(got, text, ok)

    def _reject(self, ch: Channel, why: str):
        """没通过校验的丢弃并记审计。入口对外开放，同一种原因每分钟最多记一条，免得被人用来刷爆审计。"""
        key, now = (ch.id, why), time.monotonic()
        slot = self.bad.setdefault(key, [float("-inf"), 0])
        slot[1] += 1
        if now - slot[0] < 60:
            return
        n, slot[0], slot[1] = slot[1], now, 0
        with self.store.write() as c:
            old = c.execute(select(db.channel_state.c.bad_count).where(db.channel_state.c.id == ch.id)).scalar() or 0
            record_state(c, ch.id, bad_at=now_iso(), bad_reason=why[:200], bad_count=old + n)
            notify.event(self.store, c, "callback.rejected", ch.name, f"回调没有通过校验，已丢弃：{why}" + (f"（约 {n} 次）" if n > 1 else ""))

    def _click(self, ch: Channel, k: Click) -> tuple[str, bool, dict | None]:
        """验签之后：认出是哪次推送、是不是本人点的、审批单还在不在。返回（提示, 成功没有, 要更新的卡片内容）。"""
        store, t = self.store, db.deliveries
        did = k.token.partition("_")[0]
        if not hmac.compare_digest(notify.token(store, did).encode(), k.token.encode()) or k.decision not in ("approve", "reject"):
            raise BadCallback("卡片令牌或决定不正确")
        with store.write() as c:
            r = c.execute(select(t).where(t.c.id == did, t.c.channel == ch.id)).first()
            if not r:
                raise BadCallback("没有这次推送")
            if r.to[0] not in k.who:
                # 群里转发、别人代点都算
                notify.event(store, c, "callback.rejected", self._target(c, r.approval_id) or ch.name, f"点按钮的人不是收件人 {r.user_name}，已丢弃", change_id=r.approval_id, im_user="、".join(sorted(k.who)))
                return "这张卡片不是发给你的，没有处理", False, None
            if r.kind == "test":
                if not r.clicked_at:
                    b = db.bindings
                    taken = c.execute(select(b.c.user_name).where(b.c.channel == ch.id, b.c.im_user == r.to[0], b.c.user_id != r.user_id)).scalar()
                    why = "这张测试卡片已作废，请重新发一张" if r.result or r.created_at < notify.later(minutes=-TEST_MINUTES) else f"这个 IM 账号已经绑定给 {taken}" if taken else ""
                    if why:
                        notify.event(store, c, "callback.ignored", r.user_name, f"点了测试卡片，没有绑定：{why}", im_user=r.to[0])
                        return why, False, None
                    record_state(c, ch.id, callback_at=now_iso())
                    self._bind(c, r, proven=True)
                    c.execute(update(t).where(t.c.id == did).values(clicked_at=now_iso(), result="已确认"))
                return "收到，回调正常，账号已绑定", True, r.payload
            # 定时清理每 15 秒才跑一次，这里先把刚到期的处理掉，时限才是准的
            expire(store, c)
            target = self._target(c, r.approval_id)
            if r.result:
                notify.event(store, c, "callback.duplicate", target, f"{r.user_name} 重复点击，已丢弃。第一次的结果：{r.result}", change_id=r.approval_id)
                return r.result, True, r.payload
            b, u = notify.binding(c, ch.id, r.user_id), notify.person(c, r.user_id)
            route = c.execute(select(db.approvals.c.route).where(db.approvals.c.id == r.approval_id)).scalar() or {}
            why = ("IM 账号的绑定已解除" if not b or not b.proven or not b.approver or b.im_user != r.to[0] else "账号已在身份系统中禁用" if u and not u.active else "已经没有流程审批人角色" if access.lost(c, r.user_id, "approver")
                   else "授权已被吊销，请重新登录控制台之后再审批" if nhi.signed_out(c, r.user_id)
                   else "增强校验没有通过：员工目录里没有这个人" if route.get("directory_check") and not u else "")
            if not why:
                actor = {"id": b.user_id, "name": b.user_name, "roles": ["approver"]}
                try:
                    service.decide(store, c, r.approval_id, k.decision == "approve", actor, "在 IM 里审批", im_channel=ch.id, im_user=r.to[0], im_reference=k.reference, signature="已验证")
                except Problem as e:
                    why = str(e)
            if why:
                notify.event(store, c, "callback.ignored", target, f"{r.user_name} 点了“{'同意' if k.decision == 'approve' else '拒绝'}”，没有处理：{why}", change_id=r.approval_id, im_user=r.to[0])
                return f"没有处理：{why}", False, r.payload
            result = "已同意" if k.decision == "approve" else "已拒绝"
            c.execute(update(t).where(t.c.id == did).values(clicked_at=now_iso(), result=result))
            c.execute(update(db.approvals).where(db.approvals.c.id == r.approval_id).values(im_user=r.to[0], reference=k.reference[:160]))
            notify.event(store, c, "result", target, f"{r.user_name} 在{ch.name}里{result}，签名已验证", actor, change_id=r.approval_id, im_user=r.to[0], im_reference=k.reference)
            return result, True, r.payload
