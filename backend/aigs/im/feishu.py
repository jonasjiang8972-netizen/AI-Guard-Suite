"""飞书（Lark 国际版把地址填成 https://open.larksuite.com）。

按官方 SDK lark-oapi 1.12.0 实现：回调可以加密（AES-256-CBC，密钥是 Encrypt Key 的 SHA-256），
签名 = sha256(时间戳 + nonce + Encrypt Key + 请求体)，并核对 Verification Token。回调要在 3 秒内应答。
"""
import hashlib
import hmac
import json

from .base import Adapter, BadCallback, Callback, Card, Click, ImError, Reply, fresh
from .crypto import decrypt, unbase64


class Feishu(Adapter):
    async def _login(self) -> tuple[str, int]:
        r = await self.call("POST", f"{self.ch.base}/open-apis/auth/v3/tenant_access_token/internal", json={"app_id": self.ch.app_id, "app_secret": await self.secret()})
        if r.get("code") != 0:
            raise ImError(f"飞书登录失败：{r.get('msg')}（{r.get('code')}）")
        return r["tenant_access_token"], int(r.get("expire") or 7200)

    async def push(self, card: Card, to: str) -> str:
        r = await self.call(
            "POST", f"{self.ch.base}/open-apis/im/v1/messages", params={"receive_id_type": "open_id" if to.startswith("ou_") else "user_id"},
            headers={"authorization": f"Bearer {await self.login()}"}, json={"receive_id": to, "msg_type": "interactive", "content": json.dumps(self._card(card), ensure_ascii=False)})
        if r.get("code") != 0:
            raise ImError(f"飞书发送失败：{r.get('msg')}（{r.get('code')}）")
        return str((r.get("data") or {}).get("message_id") or "")

    def _card(self, card: Card, result: str = "") -> dict:
        # 正文一律用 plain_text：理由是人写的，不能让里面的标记变成 @所有人 或链接
        text = lambda s: {"tag": "plain_text", "content": s}  # noqa: E731
        els = [{"tag": "div", "text": text(f"{k}：{v}")} for k, v in card.facts]
        acts = [] if result else [{"tag": "button", "text": text(t), "type": "primary" if d == "approve" else "danger", "value": {"aigs": card.token, "decision": d}} for d, t in card.buttons]
        if card.link:
            acts.append({"tag": "button", "text": text("到控制台查看"), "type": "default", "url": card.link})
        if result:
            els.append({"tag": "div", "text": text(result)})
        return {"config": {"wide_screen_mode": True}, "header": {"title": text(card.title), "template": "grey" if result else "blue"}, "elements": els + ([{"tag": "action", "actions": acts}] if acts else [])}

    async def parse(self, cb: Callback) -> Click | Reply:
        key, token = await self.secret("key_ref"), await self.secret("token_ref")
        ts, sig = cb.headers.get("x-lark-request-timestamp", ""), cb.headers.get("x-lark-signature", "")
        want = hashlib.sha256((ts + cb.headers.get("x-lark-request-nonce", "") + key).encode() + cb.body).hexdigest()
        # 先验签再解密，不拿来历不明的密文去解
        if sig and not hmac.compare_digest(want.encode(), sig.encode()):
            raise BadCallback("签名不正确")
        try:
            d = json.loads(cb.body)
            if enc := d.get("encrypt"):
                raw = unbase64(enc)
                d = json.loads(decrypt(hashlib.sha256(key.encode()).digest(), raw[:16], raw[16:]))
        except (ValueError, AttributeError, TypeError) as e:
            raise BadCallback("回调内容不正确") from e
        same = lambda v: hmac.compare_digest(str(v or "").encode(), token.encode())  # noqa: E731
        # 在飞书后台保存回调地址时的验证请求，不带签名
        if d.get("type") == "url_verification":
            if not same(d.get("token")):
                raise BadCallback("Verification Token 不一致")
            return Reply({"challenge": d.get("challenge")})
        if not sig:
            raise BadCallback("签名不正确")
        fresh(ts)
        head, ev = d.get("header") or {}, d.get("event") or {}
        if not same(head.get("token")) or head.get("app_id") != self.ch.app_id:
            raise BadCallback("Verification Token 或应用不一致")
        if head.get("event_type") != "card.action.trigger":
            return Reply({})
        op, value = ev.get("operator") or {}, (ev.get("action") or {}).get("value") or {}
        if not isinstance(value, dict) or not value.get("aigs"):
            raise BadCallback("不是平台发出的卡片")
        return Click(str(value["aigs"]), str(value.get("decision")), {str(op[k]) for k in ("open_id", "user_id") if op.get(k)}, str(head.get("event_id") or ""))

    def answer(self, click: Click, text: str, ok: bool) -> Reply:
        out: dict = {"toast": {"type": "success" if ok else "error", "content": text}}
        if card := click.extra.get("card"):
            out["card"] = {"type": "raw", "data": self._card(card, text)}
        return Reply(out)
