"""企业微信模板卡片（按钮交互型）。

签名 = sha1(排序后拼接的 Token、时间戳、nonce、密文)；正文用 EncodingAESKey 做 AES-256-CBC 加密，明文末尾带企业 ID，要核对。
官方开发文档没有读到正文，加解密按开源 SDK wechatpy 1.8.18 实现，上线前要在真实企业里测一次。
"""
import base64
import hashlib
import hmac
import re
import struct
from xml.etree import ElementTree

from .base import Adapter, BadCallback, Callback, Card, Click, ImError, Reply, fresh
from .crypto import decrypt, unbase64

_ENC = re.compile(rb"<Encrypt>\s*(?:<!\[CDATA\[)?\s*([A-Za-z0-9+/=]+)\s*(?:\]\]>)?\s*</Encrypt>")


class WeCom(Adapter):
    async def _login(self) -> tuple[str, int]:
        r = await self.call("GET", f"{self.ch.base}/cgi-bin/gettoken", params={"corpid": self.ch.app_id, "corpsecret": await self.secret()})
        if r.get("errcode"):
            raise ImError(f"企业微信登录失败（{r['errcode']}）")
        return r["access_token"], int(r.get("expires_in") or 7200)

    async def _api(self, path: str, body: dict) -> dict:
        r = await self.call("POST", f"{self.ch.base}/cgi-bin/message/{path}", params={"access_token": await self.login()}, json=body)
        if r.get("errcode") or r.get("invaliduser"):
            raise ImError(f"企业微信发送失败：{'收件人不在应用可见范围' if r.get('invaliduser') else r.get('errmsg', '')}（{r.get('errcode')}）"[:200])
        return r

    async def push(self, card: Card, to: str) -> str:
        if "|" in to or to.startswith("@"):  # @all 和 | 会变成群发
            raise ImError("企业微信账号不正确")
        link = {"type": 1, "url": card.link} if card.link else None
        # 卡片的键值区每项只能放很短的字，长内容放副标题
        short, long = [f for f in card.facts if len(f[1]) <= 26][:6], [f for f in card.facts if len(f[1]) > 26]
        body = {"main_title": {"title": card.title[:36]}, "sub_title_text": "\n".join(f"{k}：{v}" for k, v in long)[:512],
                "horizontal_content_list": [{"keyname": k[:5], "value": v} for k, v in short]}
        if card.token:
            body |= {"card_type": "button_interaction", "task_id": card.token, "button_list": [{"text": t, "style": 1 if d == "approve" else 2, "key": d} for d, t in card.buttons]}
            if link:
                body |= {"card_action": link}
        elif link:
            body |= {"card_type": "text_notice", "card_action": link, "jump_list": [{"type": 1, "url": card.link, "title": "到控制台查看"}]}
        else:
            r = await self._api("send", {"touser": to, "msgtype": "text", "agentid": int(self.ch.agent_id), "text": {"content": card.title + "\n" + "\n".join(f"{k}：{v}" for k, v in card.facts)}})
            return str(r.get("msgid") or "")
        r = await self._api("send", {"touser": to, "msgtype": "template_card", "agentid": int(self.ch.agent_id), "template_card": body})
        return str(r.get("msgid") or "")

    async def parse(self, cb: Callback) -> Click | Reply:
        q, token = cb.query, await self.secret("token_ref")
        if echo := q.get("echostr"):
            enc = echo
        elif m := _ENC.search(cb.body):
            enc = m.group(1).decode()
        else:
            raise BadCallback("回调内容不正确")
        want = hashlib.sha1("".join(sorted([token, q.get("timestamp", ""), q.get("nonce", ""), enc])).encode()).hexdigest()
        if not hmac.compare_digest(want.encode(), q.get("msg_signature", "").encode()):
            raise BadCallback("签名不正确")
        fresh(q.get("timestamp"))
        try:
            key = base64.b64decode(await self.secret("key_ref") + "=")
            if len(key) != 32:
                raise ValueError
        except ValueError as e:
            raise BadCallback("EncodingAESKey 配置不正确") from e
        plain = decrypt(key, key[:16], unbase64(enc), 32)
        size = struct.unpack(">I", plain[16:20])[0] if len(plain) >= 20 else -1
        if size < 0 or plain[20 + size:] != self.ch.app_id.encode():
            raise BadCallback("企业 ID 不一致")
        msg = plain[20:20 + size]
        if echo:  # 在企业微信后台保存回调地址时的验证请求
            return Reply(msg, "text/plain")
        try:
            x = {n.tag: n.text or "" for n in ElementTree.fromstring(msg)}
        except ElementTree.ParseError as e:
            raise BadCallback("回调内容不正确") from e
        if x.get("Event") != "template_card_event":
            return Reply(b"", "text/plain")
        return Click(x.get("TaskId", ""), x.get("EventKey", ""), {x.get("FromUserName", "")}, x.get("TaskId", "")[:32], {"response_code": x.get("ResponseCode", ""), "user": x.get("FromUserName", "")})

    def answer(self, click: Click, text: str, ok: bool) -> Reply:
        return Reply(b"", "text/plain")

    async def after(self, click: Click, text: str):
        """企业微信要另外调接口，才能把按钮换成处理结果。"""
        if code := click.extra.get("response_code"):
            await self._api("update_template_card", {"userids": [click.extra["user"]], "agentid": int(self.ch.agent_id), "response_code": code, "button": {"replace_name": text[:20]}})
