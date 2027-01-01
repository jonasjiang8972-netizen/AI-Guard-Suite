"""钉钉互动卡片。

按官方 SDK dingtalk-stream 0.24.3 和官方文档“事件回调”实现。两点和别家不同：
- 卡片样式要客户在钉钉卡片平台上做成模板，变量名见 docs/07-runtime-core.md。
- 回调签名 = base64(HMAC-SHA256(密钥, 时间戳))，只覆盖时间戳，不覆盖请求体。所以另外用 outTrackId 里猜不到的令牌认出是哪次推送。
"""
import base64
import hashlib
import hmac
import json
import uuid

from .base import Adapter, BadCallback, Callback, Card, Click, ImError, Reply, fresh


class DingTalk(Adapter):
    async def _login(self) -> tuple[str, int]:
        r = await self.call("POST", f"{self.ch.base}/v1.0/oauth2/accessToken", json={"appKey": self.ch.app_id, "appSecret": await self.secret()})
        if not r.get("accessToken"):
            raise ImError("钉钉登录失败，请检查 AppKey 和 AppSecret")
        return r["accessToken"], int(r.get("expireIn") or 7200)

    async def push(self, card: Card, to: str) -> str:
        body = {
            "cardTemplateId": self.ch.template_id, "outTrackId": card.token or uuid.uuid4().hex,
            "cardData": {"cardParamMap": {"title": card.title, "detail": "\n".join(f"{k}：{v}" for k, v in card.facts), "link": card.link, "buttons": "true" if card.token else "false", "status": ""}},
            "openSpaceId": f"dtv1.card//IM_ROBOT.{to}", "imRobotOpenDeliverModel": {"spaceType": "IM_ROBOT"}, "imRobotOpenSpaceModel": {"supportForward": False}}
        if card.token:
            body |= {"callbackType": "HTTP", "callbackRouteKey": self.ch.route_key}
        r = await self.call("POST", f"{self.ch.base}/v1.0/card/instances/createAndDeliver", json=body, headers={"x-acs-dingtalk-access-token": await self.login()})
        if r.get("success") is False:
            raise ImError("钉钉没有投放这张卡片")
        # 整体成功时，单个人也可能投放失败
        for x in ((r.get("result") or {}).get("deliverResults") or []):
            if x.get("success") is False:
                raise ImError(f"钉钉没有投放成功：{x.get('errorMsg') or ''}"[:200])
        return str((r.get("result") or {}).get("outTrackId") or "")

    async def parse(self, cb: Callback) -> Click | Reply:
        ts = cb.headers.get("x-ddpaas-signature-timestamp", "")
        want = base64.b64encode(hmac.new((await self.secret("key_ref")).encode(), ts.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(want, cb.headers.get("x-ddpaas-signature", "").encode()):
            raise BadCallback("签名不正确")
        fresh(ts, 1000)
        try:
            d = json.loads(cb.body)
            if d.get("type") != "actionCallback":
                return Reply({})
            params = json.loads(d["content"])["cardPrivateData"].get("params") or {}
            return Click(str(d["outTrackId"]), str(params.get("action")), {str(d["userId"])}, str(d["outTrackId"])[:32])
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise BadCallback("回调内容不完整") from e

    def answer(self, click: Click, text: str, ok: bool) -> Reply:
        # 返回的数据会整体替换卡片的公有数据，所以要带全
        card = click.extra.get("card")
        if not card:
            return Reply({})
        return Reply({"cardData": {"cardParamMap": {"title": card.title, "detail": "\n".join(f"{k}：{v}" for k, v in card.facts), "link": card.link, "buttons": "false", "status": text}}})
