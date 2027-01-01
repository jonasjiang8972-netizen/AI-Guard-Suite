"""流程审批通道的接口（前端 PRD P-17）：IM 通道、绑定、审批设置、通知设置，以及 IM 回调入口。"""
from fastapi import Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update

from .. import netcheck
from ..im import Callback, Channel
from ..mail import MailError
from . import db, nhi, notify
from .approvals import Hub, void_tests
from .service import Problem, admin_event

MAX_CALLBACK = 64 * 1024
# 改了这些就等于换了一家，原来在 IM 里做过的确认不再算数
IDENTITY = ("kind", "url", "app_id", "tenant", "secret_ref", "key_ref", "token_ref")


class TestIn(BaseModel):
    im_user: str = Field(min_length=1, max_length=160, pattern=r"^[^\s|]+$")


class MailIn(BaseModel):
    to: str = Field(max_length=320)


def register(app, store, settings, need, hub: Hub):
    def usable(c, channel: str, users: list[str], approver: bool):
        if not db.get_doc(c, db.im_channels, channel):
            raise Problem(422, "没有这个通道")
        for u in users:
            b = notify.binding(c, channel, u)
            if not b or (approver and not b.approver):
                raise Problem(422, f"{u} 还没有在这个通道绑定 IM 账号" + ("，或者没有流程审批人角色" if approver else ""))

    @app.get("/api/approval-settings")
    def overview(user: dict = Depends(need("channels", "view"))):
        t = db.channel_state
        with store.read() as c:
            state = {r.id: dict(r._mapping) for r in c.execute(select(t))}
            return {
                "channels": [{**d, "state": state.get(d["id"]), "callback_url": f"{settings.console_url}/im/{d['id']}/callback"} for d in db.all_docs(c, db.im_channels)],
                "bindings": [dict(r._mapping) for r in c.execute(select(db.bindings).order_by(db.bindings.c.user_name))],
                "rule_change": db.get_doc(c, db.notify_routes, notify.RULE_CHANGE), "notice": db.get_doc(c, db.notify_routes, notify.NOTICE),
                "mail": {"configured": bool(settings.smtp_host), "host": settings.smtp_host, "from": settings.smtp_from, "state": state.get("mail")}, "console_url": settings.console_url}

    # ---------- 通道：系统管理员 ----------

    @app.put("/api/im-channels/{cid}")
    def put_channel(cid: str, body: dict, user: dict = Depends(need("channels"))):
        ch = Channel(**{**body, "id": cid})
        if ch.mode == "link" and not settings.console_url:
            raise Problem(422, "链接方式要先用 AIGS_CONSOLE_URL 配置控制台地址，否则卡片里没有链接")
        with store.write() as c:
            old = db.get_doc(c, db.im_channels, cid)
            if ch.url and (not old or old.get("url") != ch.url) and (why := netcheck.problem(ch.url, True)):
                raise Problem(422, why)
            for ref in ch.refs():
                nhi.check_ref(store, c, ref)
                nhi.adopt(store, c, ref, "", f"{ch.name} 通知通道")
            db.put_doc(c, db.im_channels, cid, ch.model_dump())
            if old and any(old.get(k) != getattr(ch, k) for k in IDENTITY):
                c.execute(update(db.bindings).where(db.bindings.c.channel == cid).values(proven=False))
                c.execute(delete(db.channel_state).where(db.channel_state.c.id == cid))
                void_tests(c, cid)
            admin_event(store, c, user, "im-channel.save", cid, f"{ch.name}（{'卡片按钮' if ch.mode == 'card' else '链接方式'}）")
        return {"ok": True}

    @app.delete("/api/im-channels/{cid}")
    def delete_channel(cid: str, user: dict = Depends(need("channels"))):
        with store.write() as c:
            if any(d.get("enabled") and d.get("channel") == cid for d in db.all_docs(c, db.notify_routes)):
                raise Problem(409, "还有审批或通知在用这个通道，请先改掉")
            if not c.execute(delete(db.im_channels).where(db.im_channels.c.id == cid)).rowcount:
                raise Problem(404, "没有这个通道")
            c.execute(delete(db.bindings).where(db.bindings.c.channel == cid))
            c.execute(delete(db.channel_state).where(db.channel_state.c.id == cid))
            void_tests(c, cid)
            admin_event(store, c, user, "im-channel.delete", cid)
        return {"ok": True}

    @app.post("/api/im-channels/{cid}/check")
    async def check_channel(cid: str, user: dict = Depends(need("channels"))):
        error = await hub.check(cid)
        return {"ok": not error, "detail": error or "连接正常"}

    @app.post("/api/im-channels/{cid}/test")
    async def test_channel(cid: str, body: TestIn, user: dict = Depends(need("channels", "view"))):
        """给自己发测试卡片。点一下“收到”，就绑定了自己的 IM 账号。"""
        return await hub.test(cid, body.im_user, user, "approver" in user["roles"])

    @app.delete("/api/im-channels/{cid}/bindings/{user_id}")
    def unbind(cid: str, user_id: str, user: dict = Depends(need("channels", "view"))):
        if user_id != user["id"] and not any(user["access"].scope(f, "edit") is None for f in ("channels", "routing")):
            raise Problem(403, "只能解除自己的绑定")
        t = db.bindings
        with store.write() as c:
            row = notify.binding(c, cid, user_id)
            if not row:
                raise Problem(404, "没有这个绑定")
            c.execute(delete(t).where(t.c.channel == cid, t.c.user_id == user_id))
            void_tests(c, cid, user_id)
            notify.event(store, c, "unbind", row.user_name, f"解除 IM 账号 {row.im_user} 的绑定（通道 {cid}）", user)
        return {"ok": True}

    # ---------- 审批和通知设置：安全管理员 ----------

    @app.put("/api/approval-settings/rule_change")
    def put_route(body: notify.Route, user: dict = Depends(need("routing"))):
        with store.write() as c:
            if body.enabled:
                usable(c, body.channel, [x.user_id for x in body.levels], True)
            if len({x.user_id for x in body.levels}) < len(body.levels):
                raise Problem(422, "同一个人不能出现两次")
            if body.cc and not settings.smtp_host:
                raise Problem(422, "还没有配置邮件服务器，不能抄送邮件")
            db.put_doc(c, db.notify_routes, notify.RULE_CHANGE, body.model_dump())
            how = f"通道 {body.channel}，{' → '.join(f'{x.title} {x.user_id}' for x in body.levels)}，每人 {body.timeout_minutes} 分钟，抄送 {len(body.cc)} 人" if body.enabled else "停用 IM 审批，改为只在控制台审批"
            admin_event(store, c, user, "approval-route.save", notify.RULE_CHANGE, how)
        return {"ok": True}

    @app.put("/api/approval-settings/notice")
    def put_notice(body: notify.NoticeRoute, user: dict = Depends(need("routing"))):
        with store.write() as c:
            if body.channel:
                usable(c, body.channel, body.users, False)
            if body.emails and not settings.smtp_host:
                raise Problem(422, "还没有配置邮件服务器，不能发邮件")
            db.put_doc(c, db.notify_routes, notify.NOTICE, body.model_dump())
            admin_event(store, c, user, "approval-route.save", notify.NOTICE, f"通知{'开启' if body.enabled else '关闭'}，默认收件 {len(body.users)} 个 IM 账号、{len(body.emails)} 个邮箱")
        return {"ok": True}

    @app.post("/api/mail/test")
    async def test_mail(body: MailIn, user: dict = Depends(need("channels"))):
        try:
            to = notify.check_emails([body.to])
        except ValueError as e:
            raise Problem(422, str(e)) from e
        if not to:
            raise Problem(422, "请填写邮箱")
        try:
            await hub.mailer.send(to, "[AI Guard Suite] 测试邮件", f"{user['name']} 在控制台发了这封测试邮件，收到就说明邮件通道正常。")
        except MailError as e:
            raise Problem(502, str(e)) from e
        with store.write() as c:
            admin_event(store, c, user, "mail.test", "", f"发测试邮件到 {to[0]}")
        return {"ok": True}

    # ---------- IM 回调入口：不用登录，靠签名 ----------
    # 单独放在 /im/ 下，方便客户的 WAF 只放行这一个前缀

    @app.api_route("/im/{cid}/callback", methods=["GET", "POST"])
    async def callback(cid: str, request: Request):
        body = b""
        async for part in request.stream():
            body += part
            if len(body) > MAX_CALLBACK:
                return JSONResponse({"detail": "内容太大"}, 413)
        r = await hub.callback(cid, Callback({k.lower(): v for k, v in request.headers.items()}, dict(request.query_params), body))
        return JSONResponse(r.body, r.status) if isinstance(r.body, dict) else Response(r.body, r.status, media_type=r.media)


def progress(c, change_id: str) -> dict | None:
    """一张审批单走到谁那里了，给审批页面用。"""
    row = c.execute(select(db.approvals).where(db.approvals.c.id == change_id)).first()
    if not row:
        return None
    t = db.deliveries
    sent = c.execute(select(t.c.kind, t.c.level, t.c.user_name, t.c.to, t.c.status, t.c.sent_at, t.c.created_at, t.c.error, t.c.result).where(t.c.approval_id == change_id).order_by(t.c.created_at)).all()
    levels = row.route["levels"]
    return {"channel": row.route["channel"], "now": levels[row.level]["title"] if 0 <= row.level < len(levels) else "", "user_name": row.user_name, "user_id": row.user_id, "deadline": row.deadline,
            "next": levels[row.level + 1]["title"] if row.level + 1 < len(levels) else "", "degraded": row.degraded, "reference": row.reference,
            "deliveries": [{**dict(r._mapping), "to": len(r.to or [])} for r in sent]}
