"""四家 IM 和通用接口的推送格式、回调校验。签名按官方 SDK 的算法在测试里独立算一遍。"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import struct
import time
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from pydantic import ValidationError

from aigs.im import ADAPTERS, BadCallback, Callback, Card, Channel, ImError, Reply
from aigs.im.generic import sign

CARD = Card("待审批：规则变更", [("发起人", "孙岚"), ("理由", "**加粗** <at id=all></at>")], "https://aigs.example/#/rules/changes", "d" * 32 + "_" + "a" * 32)
AES = base64.b64encode(bytes(range(32))).decode().rstrip("=")
SECRETS = {"env:S": "app-secret", "env:T": "verify-token", "env:K": "encrypt-key", "env:AES": AES}


class Creds:
    async def get(self, ref):
        return SECRETS[ref]


def make(kind, handler=None, **kw):
    base = {"generic": {"url": "https://bridge.example/push", "secret_ref": "env:S"}, "feishu": {"app_id": "cli_1", "secret_ref": "env:S", "token_ref": "env:T", "key_ref": "env:K"},
            "dingtalk": {"app_id": "ding1", "secret_ref": "env:S", "key_ref": "env:K", "template_id": "tpl", "route_key": "route"},
            "wecom": {"app_id": "ww1", "agent_id": "1000002", "secret_ref": "env:S", "token_ref": "env:T", "key_ref": "env:AES"},
            "teams": {"app_id": "bot-1", "tenant": "tenant-1", "secret_ref": "env:S"}}[kind]
    return ADAPTERS[kind](Channel(id="x", name="测试", kind=kind, **{**base, **kw}), Creds(), httpx.MockTransport(handler) if handler else None)


def parse(ad, body=b"", headers=None, query=None):
    return asyncio.run(ad.parse(Callback({k.lower(): v for k, v in (headers or {}).items()}, query or {}, body)))


def rejected(ad, *a, **kw):
    with pytest.raises(BadCallback):
        parse(ad, *a, **kw)


def encrypt(key, iv, data, block):
    n = block - len(data) % block
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(data + bytes([n]) * n) + e.finalize()


# ---------- 通用接口 ----------

def test_generic_signs_push_and_verifies_callback():
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"message_id": "m1"})
    ad = make("generic", handler)
    assert asyncio.run(ad.push(CARD, "u1")) == "m1"
    h = seen[0].headers
    assert h["x-aigs-signature"] == hmac.new(b"app-secret", h["x-aigs-timestamp"].encode() + b"." + seen[0].content, hashlib.sha256).hexdigest()
    assert [b["decision"] for b in json.loads(seen[0].content)["buttons"]] == ["approve", "reject"]

    body, now = json.dumps({"token": "t", "decision": "approve", "approver": "u1", "reference": "R1"}).encode(), str(int(time.time()))
    k = parse(ad, body, {"X-AIGS-Timestamp": now, "X-AIGS-Signature": sign("app-secret", now, body)})
    assert (k.token, k.decision, k.who, k.reference) == ("t", "approve", {"u1"}, "R1")
    rejected(ad, body, {"X-AIGS-Timestamp": now, "X-AIGS-Signature": sign("other", now, body)})
    rejected(ad, body.replace(b"approve", b"reject"), {"X-AIGS-Timestamp": now, "X-AIGS-Signature": sign("app-secret", now, body)})
    old = str(int(time.time()) - 400)
    rejected(ad, body, {"X-AIGS-Timestamp": old, "X-AIGS-Signature": sign("app-secret", old, body)})
    rejected(ad, body)


# ---------- 飞书 ----------

def feishu_event(**over):
    return json.dumps({"schema": "2.0", "header": {"event_id": "ev1", "token": "verify-token", "event_type": "card.action.trigger", "app_id": "cli_1", **over},
                       "event": {"operator": {"open_id": "ou_1", "user_id": "u1"}, "action": {"tag": "button", "value": {"aigs": CARD.token, "decision": "approve"}}}})


def feishu_call(plain: str, key="encrypt-key", ts=None, sign_key="encrypt-key"):
    iv = os.urandom(16)
    body = json.dumps({"encrypt": base64.b64encode(iv + encrypt(hashlib.sha256(key.encode()).digest(), iv, plain.encode(), 16)).decode()}).encode()
    ts = ts or str(int(time.time()))
    return body, {"X-Lark-Request-Timestamp": ts, "X-Lark-Request-Nonce": "n", "X-Lark-Signature": hashlib.sha256((ts + "n" + sign_key).encode() + body).hexdigest()}


def test_feishu():
    def handler(req):
        if req.url.path.endswith("tenant_access_token/internal"):
            return httpx.Response(200, json={"code": 0, "tenant_access_token": "tk", "expire": 7200})
        d = json.loads(req.content)
        card = json.loads(d["content"])
        assert req.headers["authorization"] == "Bearer tk" and req.url.params["receive_id_type"] == ("open_id" if d["receive_id"] == "ou_1" else "user_id")
        # 人写的内容不能被当成标记解析
        assert all(x["text"]["tag"] == "plain_text" for x in card["elements"] if x["tag"] == "div")
        assert [a["value"]["decision"] for x in card["elements"] if x["tag"] == "action" for a in x["actions"] if "value" in a] == ["approve", "reject"]
        return httpx.Response(200, json={"code": 0, "data": {"message_id": "om_1"}} if d["receive_id"] != "bad" else {"code": 230001, "msg": "invalid receive_id"})
    ad = make("feishu", handler)
    assert asyncio.run(ad.push(CARD, "ou_1")) == "om_1" and asyncio.run(ad.push(CARD, "u1")) == "om_1"
    with pytest.raises(ImError, match="230001"):
        asyncio.run(ad.push(CARD, "bad"))

    k = parse(ad, *feishu_call(feishu_event()))
    assert (k.token, k.decision, k.who, k.reference) == (CARD.token, "approve", {"ou_1", "u1"}, "ev1")
    assert ad.answer(k, "已同意", True).body["toast"] == {"type": "success", "content": "已同意"}
    rejected(ad, *feishu_call(feishu_event(), sign_key="wrong"))
    rejected(ad, *feishu_call(feishu_event(), key="wrong"))
    rejected(ad, *feishu_call(feishu_event(token="wrong")))
    rejected(ad, *feishu_call(feishu_event(app_id="cli_other")))
    rejected(ad, *feishu_call(feishu_event(), ts=str(int(time.time()) - 400)))
    rejected(ad, feishu_event().encode())  # 没加密也没签名

    hello = json.dumps({"type": "url_verification", "token": "verify-token", "challenge": "abc"})
    assert parse(ad, feishu_call(hello)[0]).body == {"challenge": "abc"}
    rejected(ad, feishu_call(hello.replace("verify-token", "x"))[0])


# ---------- 钉钉 ----------

def ding_headers(ts=None, key="encrypt-key"):
    ts = ts or str(int(time.time() * 1000))
    return {"x-ddpaas-signature-timestamp": ts, "x-ddpaas-signature": base64.b64encode(hmac.new(key.encode(), ts.encode(), hashlib.sha256).digest()).decode()}


def test_dingtalk():
    def handler(req):
        if req.url.path == "/v1.0/oauth2/accessToken":
            return httpx.Response(200, json={"accessToken": "tk", "expireIn": 7200})
        d = json.loads(req.content)
        assert req.url.path == "/v1.0/card/instances/createAndDeliver" and req.headers["x-acs-dingtalk-access-token"] == "tk"
        assert d["outTrackId"] == CARD.token and d["callbackType"] == "HTTP" and d["callbackRouteKey"] == "route" and "理由：" in d["cardData"]["cardParamMap"]["detail"]
        ok = d["openSpaceId"] == "dtv1.card//IM_ROBOT.u1"
        return httpx.Response(200, json={"success": True, "result": {"outTrackId": d["outTrackId"], "deliverResults": [{"success": ok, "errorMsg": "" if ok else "user not found"}]}})
    ad = make("dingtalk", handler)
    assert asyncio.run(ad.push(CARD, "u1")) == CARD.token
    with pytest.raises(ImError, match="user not found"):
        asyncio.run(ad.push(CARD, "nobody"))
    body = json.dumps({"type": "actionCallback", "outTrackId": CARD.token, "corpId": "c", "userId": "u1", "content": json.dumps({"cardPrivateData": {"actionIds": ["1"], "params": {"action": "reject"}}})}).encode()
    k = parse(ad, body, ding_headers())
    assert (k.token, k.decision, k.who) == (CARD.token, "reject", {"u1"})
    rejected(ad, body, ding_headers(key="wrong"))
    rejected(ad, body, ding_headers(ts=str(int(time.time() * 1000) - 400_000)))
    rejected(ad, body)
    rejected(ad, b"{}x", ding_headers())


# ---------- 企业微信 ----------

def wecom_call(xml: str, corp="ww1", token="verify-token", echo=False, ts=None):
    key, msg = base64.b64decode(AES + "="), xml.encode()
    enc = base64.b64encode(encrypt(key, key[:16], os.urandom(16) + struct.pack(">I", len(msg)) + msg + corp.encode(), 32)).decode()
    ts = ts or str(int(time.time()))
    q = {"timestamp": ts, "nonce": "n", "msg_signature": hashlib.sha1("".join(sorted([token, ts, "n", enc])).encode()).hexdigest()}
    return (b"", {}, {**q, "echostr": enc}) if echo else (f"<xml><ToUserName><![CDATA[ww1]]></ToUserName><Encrypt><![CDATA[{enc}]]></Encrypt></xml>".encode(), {}, q)


def test_wecom():
    sent = []

    def handler(req):
        if req.url.path == "/cgi-bin/gettoken":
            return httpx.Response(200, json={"errcode": 0, "access_token": "tk", "expires_in": 7200})
        sent.append((req.url.path, json.loads(req.content)))
        return httpx.Response(200, json={"errcode": 0, "msgid": "m1", "invaliduser": "nobody" if sent[-1][1].get("touser") == "nobody" else ""})
    ad = make("wecom", handler)
    assert asyncio.run(ad.push(CARD, "u1")) == "m1"
    c = sent[0][1]["template_card"]
    assert c["card_type"] == "button_interaction" and c["task_id"] == CARD.token and [b["key"] for b in c["button_list"]] == ["approve", "reject"]
    for bad in ("nobody", "@all", "a|b"):
        with pytest.raises(ImError):
            asyncio.run(ad.push(CARD, bad))

    xml = f"<xml><FromUserName>u1</FromUserName><MsgType>event</MsgType><Event>template_card_event</Event><EventKey>approve</EventKey><TaskId>{CARD.token}</TaskId><ResponseCode>rc</ResponseCode></xml>"
    k = parse(ad, *wecom_call(xml))
    assert (k.token, k.decision, k.who) == (CARD.token, "approve", {"u1"})
    asyncio.run(ad.after(k, "已同意"))
    assert sent[-1][0].endswith("update_template_card") and sent[-1][1]["response_code"] == "rc" and sent[-1][1]["userids"] == ["u1"]
    assert parse(ad, *wecom_call("echo-123", echo=True)).body == b"echo-123"
    rejected(ad, *wecom_call(xml, token="wrong"))
    rejected(ad, *wecom_call(xml, corp="ww-other"))
    rejected(ad, *wecom_call(xml, ts=str(int(time.time()) - 400)))
    rejected(ad, b"<xml/>")


# ---------- Teams ----------

class Bot:
    def __init__(self):
        self.key, self.fetches, self.sent = rsa.generate_private_key(public_exponent=65537, key_size=2048), 0, []
        self.jwk = {**jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True), "kid": "k1", "endorsements": ["msteams"]}

    def __call__(self, req):
        if "openidconfiguration" in req.url.path:
            self.fetches += 1
            return httpx.Response(200, json={"jwks_uri": "https://login.botframework.com/v1/.well-known/keys"})
        if req.url.path.endswith("/keys"):
            return httpx.Response(200, json={"keys": [self.jwk]})
        if req.url.path.endswith("/token"):
            assert parse_qs(req.content.decode())["scope"] == ["https://api.botframework.com/.default"] and "/tenant-1/" in req.url.path
            return httpx.Response(200, json={"access_token": "tk", "expires_in": 3600})
        self.sent.append((req.url.path, json.loads(req.content)))
        return httpx.Response(201, json={"id": "conv1" if req.url.path.endswith("/conversations") else "act1"})

    def call(self, key=None, kid="k1", body=None, **claims):
        act = {"type": "invoke", "name": "adaptiveCard/action", "id": "a1", "channelId": "msteams", "serviceUrl": "https://smba.trafficmanager.net/teams/", "channelData": {"tenant": {"id": "tenant-1"}},
               "from": {"id": "29:x", "aadObjectId": "oid-1"}, "value": {"action": {"type": "Action.Execute", "verb": "approve", "data": {"aigs": CARD.token}}}, **(body or {})}
        now = int(time.time())
        token = jwt.encode({"iss": "https://api.botframework.com", "aud": "bot-1", "serviceurl": "https://smba.trafficmanager.net/teams/", "nbf": now, "exp": now + 3600, **claims}, key or self.key, "RS256", headers={"kid": kid})
        return json.dumps(act).encode(), {"Authorization": f"Bearer {token}"}


def test_teams():
    bot = Bot()
    ad = make("teams", bot)
    assert asyncio.run(ad.push(CARD, "oid-1")) == "act1"
    card = bot.sent[-1][1]["attachments"][0]["content"]
    assert [a["verb"] for a in card["actions"] if a["type"] == "Action.Execute"] == ["approve", "reject"] and '"TextBlock"' not in json.dumps(card)
    k = parse(ad, *bot.call())
    assert (k.token, k.decision, k.who) == (CARD.token, "approve", {"29:x", "oid-1"})
    assert ad.answer(k, "已同意", True).body["statusCode"] == 200
    assert isinstance(parse(ad, *bot.call(body={"type": "message"})), Reply)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for bad in (bot.call(key=other), bot.call(aud="bot-2"), bot.call(iss="https://evil.example"), bot.call(exp=int(time.time()) - 4000), bot.call(serviceurl="https://evil.example"),
                bot.call(body={"channelId": "webchat"}), bot.call(body={"channelData": {"tenant": {"id": "tenant-2"}}}), (bot.call()[0], {})):
        rejected(ad, *bad)
    n = bot.fetches
    for i in range(5):  # 伪造的公钥编号不能让平台反复去取公钥
        rejected(ad, *bot.call(kid=f"fake{i}"))
    assert bot.fetches == n
    bot.jwk.pop("endorsements")
    rejected(make("teams", bot), *bot.call())


# ---------- 配置 ----------

def test_channel_needs_its_fields():
    with pytest.raises(ValidationError, match="Encrypt Key"):
        make("feishu", key_ref="")
    make("feishu", key_ref="", token_ref="", mode="link")  # 链接方式不收回调，可以不填
    with pytest.raises(ValidationError):
        make("generic", url="ftp://x")


@pytest.mark.parametrize("kind", ["feishu", "wecom", "dingtalk", "teams"])
def test_link_mode_card_has_no_buttons(kind):
    bodies = []

    def handler(req):
        bodies.append(req.content.decode())
        return httpx.Response(200, json={"code": 0, "errcode": 0, "tenant_access_token": "t", "access_token": "t", "accessToken": "t", "id": "1", "data": {}})
    asyncio.run(make(kind, handler, mode="link").push(Card("标题", [("理由", "x")], "https://aigs.example/"), "u1"))
    assert "https://aigs.example/" in bodies[-1] and "approve" not in bodies[-1] and "callbackRouteKey" not in bodies[-1]


def test_error_text_never_contains_secret():
    def handler(req):
        raise httpx.ConnectError("boom https://qyapi.weixin.qq.com/cgi-bin/gettoken?corpsecret=app-secret")
    for kind in ADAPTERS:
        with pytest.raises(ImError) as e:
            asyncio.run(make(kind, handler).push(CARD, "u1"))
        assert "app-secret" not in str(e.value)
