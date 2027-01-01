"""通用接口：一期没有专门适配的 IM（Slack、LINE WORKS、企业自建 IM）由客户的转接服务对接。

双向用同一个密钥签名：X-AIGS-Signature = hex(HMAC-SHA256(密钥, 时间戳 + "." + 请求体))，时间戳放在 X-AIGS-Timestamp，单位秒。
"""
import hashlib
import hmac
import json
import time

from .base import Adapter, BadCallback, Callback, Card, Click, Reply, fresh


def sign(secret: str, timestamp: str, body: bytes) -> str:
    return hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


class Generic(Adapter):
    async def _post(self, doc: dict) -> dict:
        body, ts = json.dumps(doc, ensure_ascii=False).encode(), str(int(time.time()))
        return await self.call("POST", self.ch.url, content=body, headers={
            "content-type": "application/json", "x-aigs-timestamp": ts, "x-aigs-signature": sign(await self.secret(), ts, body)})

    async def check(self):
        self.forget()
        await self._post({"type": "ping"})

    async def push(self, card: Card, to: str) -> str:
        r = await self._post({"type": "card", "to": to, "title": card.title, "facts": [{"label": k, "value": v} for k, v in card.facts], "link": card.link, "token": card.token,
                              "buttons": [{"decision": d, "label": t} for d, t in card.buttons]})
        return str(r.get("message_id") or "")

    async def parse(self, cb: Callback) -> Click | Reply:
        ts = cb.headers.get("x-aigs-timestamp", "")
        if not hmac.compare_digest(sign(await self.secret(), ts, cb.body).encode(), cb.headers.get("x-aigs-signature", "").encode()):
            raise BadCallback("签名不正确")
        fresh(ts)
        try:
            d = json.loads(cb.body)
            return Click(str(d["token"]), str(d["decision"]), {str(d["approver"])}, str(d.get("reference") or ""))
        except (ValueError, KeyError, TypeError) as e:
            raise BadCallback("回调内容不完整") from e

    def answer(self, click: Click, text: str, ok: bool) -> Reply:
        return Reply({"ok": ok, "message": text})
