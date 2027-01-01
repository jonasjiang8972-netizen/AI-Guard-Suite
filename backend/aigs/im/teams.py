"""Teams 机器人，自适应卡片的 Action.Execute。

按官方 SDK botframework-connector 4.17.1 实现：回调带 Bot Connector 签发的 JWT，要核对签发方、机器人 ID、公钥的渠道背书和 serviceUrl。
机器人要先由管理员装给审批人，才能主动发消息。
"""
import json
import time
import uuid

import jwt

from .base import Adapter, BadCallback, Callback, Card, Click, ImError, Reply

ISSUER = "https://api.botframework.com"
METADATA = "https://login.botframework.com/v1/.well-known/openidconfiguration"
SCOPE = "https://api.botframework.com/.default"


class Teams(Adapter):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.keys: dict = {}
        self.keys_at, self.tried = float("-inf"), float("-inf")

    async def _login(self) -> tuple[str, int]:
        r = await self.call("POST", f"https://login.microsoftonline.com/{self.ch.tenant}/oauth2/v2.0/token", data={
            "grant_type": "client_credentials", "client_id": self.ch.app_id, "client_secret": await self.secret(), "scope": SCOPE})
        if not r.get("access_token"):
            raise ImError("Teams 登录失败，请检查机器人 App ID、租户和密钥")
        return r["access_token"], int(r.get("expires_in") or 3600)

    def _card(self, card: Card, result: str = "") -> dict:
        # 用 TextRun 放人写的内容：它不解析 Markdown
        text = lambda s, **kw: {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": s, **kw}]}  # noqa: E731
        acts = [] if result else [{"type": "Action.Execute", "title": t, "verb": d, "data": {"aigs": card.token}, "style": "positive" if d == "approve" else "destructive"} for d, t in card.buttons]
        if card.link:
            acts.append({"type": "Action.OpenUrl", "title": "到控制台查看", "url": card.link})
        return {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
                "body": [text(card.title, weight="Bolder", size="Medium"), *(text(f"{k}：{v}") for k, v in card.facts), *([text(result, weight="Bolder")] if result else [])], "actions": acts}

    async def push(self, card: Card, to: str) -> str:
        h = {"authorization": f"Bearer {await self.login()}"}
        conv = await self.call("POST", f"{self.ch.base}/v3/conversations", headers=h, json={
            "bot": {"id": self.ch.app_id}, "members": [{"id": to}], "isGroup": False, "channelData": {"tenant": {"id": self.ch.tenant}}, "tenantId": self.ch.tenant})
        if not conv.get("id"):
            raise ImError("Teams 没有返回会话，请确认机器人已装给这个人")
        r = await self.call("POST", f"{self.ch.base}/v3/conversations/{conv['id']}/activities", headers=h, json={
            "type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": self._card(card)}]})
        return str(r.get("id") or uuid.uuid4().hex)

    async def _key(self, kid: str) -> dict:
        # 公钥每天更新一次；遇到没见过的编号马上重取，但最多每分钟一次，防止有人用伪造请求刷
        now = time.monotonic()
        if (kid not in self.keys or now - self.keys_at > 86400) and now - self.tried > 60:
            self.tried = now
            try:
                url = (await self.call("GET", METADATA)).get("jwks_uri", "")
                if not url.startswith("https://login.botframework.com/"):
                    raise ImError("公钥地址不正确")
                self.keys = {k["kid"]: k for k in (await self.call("GET", url)).get("keys", [])}
            except ImError as e:
                raise BadCallback(f"取不到 Teams 的公钥：{e}") from e
            self.keys_at = now
        if kid not in self.keys:
            raise BadCallback("签名用的公钥不认识")
        return self.keys[kid]

    async def parse(self, cb: Callback) -> Click | Reply:
        token = cb.headers.get("authorization", "")
        if not token.lower().startswith("bearer "):
            raise BadCallback("没有带签名")
        token = token[7:].strip()
        try:
            act = json.loads(cb.body)
            key = await self._key(str(jwt.get_unverified_header(token).get("kid")))
            claims = jwt.decode(token, jwt.PyJWK(key).key, algorithms=["RS256", "RS384", "RS512"], audience=self.ch.app_id, issuer=ISSUER, leeway=300, options={"require": ["exp", "iss", "aud"]})
            if act.get("channelId") != "msteams" or "msteams" not in (key.get("endorsements") or []):
                raise BadCallback("不是 Teams 渠道发来的")
            if str(claims.get("serviceurl") or "").rstrip("/") != str(act.get("serviceUrl") or "").rstrip("/"):
                raise BadCallback("serviceUrl 不一致")
        except (jwt.PyJWTError, ValueError, TypeError, AttributeError) as e:
            raise BadCallback("签名不正确") from e
        tenant = ((act.get("channelData") or {}).get("tenant") or {}).get("id") or (act.get("conversation") or {}).get("tenantId")
        if tenant != self.ch.tenant:
            raise BadCallback("不是登记的租户")
        if act.get("type") != "invoke" or act.get("name") != "adaptiveCard/action":
            return Reply({})
        action, who = (act.get("value") or {}).get("action") or {}, act.get("from") or {}
        data = action.get("data") or {}
        if not isinstance(data, dict) or not data.get("aigs"):
            raise BadCallback("不是平台发出的卡片")
        return Click(str(data["aigs"]), str(action.get("verb")), {str(who[k]) for k in ("id", "aadObjectId") if who.get(k)}, str(act.get("id") or ""))

    def answer(self, click: Click, text: str, ok: bool) -> Reply:
        if card := click.extra.get("card"):
            return Reply({"statusCode": 200, "type": "application/vnd.microsoft.card.adaptive", "value": self._card(card, text)})
        return Reply({"statusCode": 200, "type": "application/vnd.microsoft.activity.message", "value": text})
