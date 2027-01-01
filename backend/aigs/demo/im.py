"""演示用的 IM 和邮箱：一个网页就是所有人的 IM，按钮点下去会带签名回调平台。只用于演示和测试，不能部署到真实环境。"""
import asyncio
import json
import threading
import time
import uuid
from email import message_from_bytes, policy
from html import escape

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from ..im.generic import sign

PEOPLE = {"im-zhou": "周衡", "im-wu": "吴宁", "im-qian": "钱越", "im-sun": "孙岚", "im-li": "李正"}
STYLE = """body{margin:0;font:14px/1.6 system-ui,"PingFang SC","Microsoft YaHei",sans-serif;background:#f2f3f5;color:#1d2129}main{max-width:720px;margin:0 auto;padding:24px 16px}
h1{font-size:18px;margin:0}header p{margin:4px 0 20px;color:#86909c}article{background:#fff;border:1px solid #e5e6eb;border-radius:4px;padding:16px;margin-bottom:12px}h2{font-size:15px;margin:0 0 4px}
.who{color:#86909c;font-size:13px;margin-bottom:10px}dl{display:grid;grid-template-columns:72px 1fr;gap:4px 12px;margin:0 0 12px}dt{color:#86909c}dd{margin:0;overflow-wrap:anywhere}form{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
button{font:inherit;padding:4px 16px;border:1px solid #c9cdd4;border-radius:2px;background:#fff;cursor:pointer}button.main{background:#165dff;border-color:#165dff;color:#fff}a{color:#165dff}.done{color:#00875a}pre{white-space:pre-wrap;margin:0;font:inherit}"""


class DemoIm:
    def __init__(self, key, callback):
        self.key, self.callback = key, callback  # 都是函数：密钥可能轮换，地址启动后才知道
        self.cards: list[dict] = []
        self.mails: list[dict] = []
        self.down = False

    def press(self, card: dict, decision: str, who: str = "", key: str = "", at: float | None = None) -> httpx.Response:
        """在 IM 里点按钮。"""
        body = json.dumps({"token": card["token"], "decision": decision, "approver": who or card["to"], "reference": "IM-" + card["id"][:8]}).encode()
        ts = str(int(at or time.time()))
        r = httpx.post(self.callback(), content=body, headers={"x-aigs-timestamp": ts, "x-aigs-signature": sign(key or self.key(), ts, body)}, timeout=10, trust_env=False)
        if r.status_code == 200:
            card["result"] = r.json()["message"]
        return r

    def wait(self, to: str, seen: int = 0, title: str = "", timeout: float = 15) -> dict:
        """等发给某人的下一张卡片。"""
        deadline = time.time() + timeout
        while time.time() < deadline:
            got = [x for x in self.cards[seen:] if x["to"] == to and title in x["title"]]
            if got:
                return got[-1]
            time.sleep(0.05)
        raise RuntimeError(f"{to} 没有收到卡片")

    def app(self) -> FastAPI:
        app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

        @app.post("/push")
        async def push(request: Request):
            body = await request.body()
            if self.down:
                return JSONResponse({"message": "服务维护中"}, 503)
            if sign(self.key(), request.headers.get("x-aigs-timestamp", ""), body) != request.headers.get("x-aigs-signature"):
                return JSONResponse({"message": "签名不正确"}, 401)
            d = json.loads(body)
            if d["type"] == "ping":
                return {"ok": True}
            if d["to"] not in PEOPLE:
                return JSONResponse({"message": "没有这个账号"}, 404)
            self.cards.append({**d, "id": uuid.uuid4().hex, "at": time.strftime("%H:%M:%S")})
            return {"message_id": self.cards[-1]["id"]}

        @app.get("/", response_class=HTMLResponse)
        def page():
            def card(x):
                buttons = "".join(f'<button name="decision" value="{b["decision"]}"{" class=main" if b["decision"] == "approve" else ""}>{escape(b["label"])}</button>' for b in x["buttons"])
                act = f'<span class="done">{escape(x["result"])}</span>' if x.get("result") else buttons
                link = f'<a href="{escape(x["link"])}" target="_blank" rel="noopener">到控制台查看</a>' if x["link"] else ""
                facts = "".join(f"<dt>{escape(f['label'])}</dt><dd>{escape(f['value'])}</dd>" for f in x["facts"])
                return f'<article><h2>{escape(x["title"])}</h2><div class="who">发给 {escape(PEOPLE[x["to"]])}（{escape(x["to"])}），{x["at"]}</div><dl>{facts}</dl><form method="post" action="/press/{x["id"]}">{act}{link}</form></article>'
            mails = "".join(f'<article><h2>{escape(m["subject"])}</h2><div class="who">邮件，发给 {escape("、".join(m["to"]))}，{m["at"]}</div><pre>{escape(m["text"])}</pre></article>' for m in reversed(self.mails[-30:]))
            cards = "".join(card(x) for x in reversed(self.cards[-30:])) or "<article>还没有收到卡片</article>"
            return f"<!doctype html><html lang=zh-CN><meta charset=utf-8><meta name=viewport content='width=device-width'><title>演示用 IM 和邮箱</title><style>{STYLE}</style><main><header><h1>演示用 IM 和邮箱</h1><p>这里能看到所有人收到的卡片和邮件。刷新页面看新消息。</p></header>{cards}{mails}</main></html>"

        @app.post("/press/{cid}")
        async def press(cid: str, request: Request):
            decision = (await request.body()).decode().partition("decision=")[2][:16]
            card = next((x for x in self.cards if x["id"] == cid), None)
            if card and decision in ("approve", "reject"):
                await asyncio.to_thread(self.press, card, decision)
            return RedirectResponse("/", 303)

        return app


class DemoMail(threading.Thread):
    """最小的 SMTP 服务，只收不发。"""

    def __init__(self, port: int, box: list[dict]):
        super().__init__(daemon=True)
        self.port, self.box, self.ready, self.down = port, box, threading.Event(), False
        self.start()
        self.ready.wait(5)

    def run(self):
        asyncio.run(self._serve())

    async def _serve(self):
        server = await asyncio.start_server(self._talk, "127.0.0.1", self.port)
        self.ready.set()
        async with server:
            await server.serve_forever()

    async def _talk(self, r: asyncio.StreamReader, w: asyncio.StreamWriter):
        say = lambda s: w.write(s.encode() + b"\r\n")  # noqa: E731
        to: list[str] = []
        say("421 busy" if self.down else "220 demo")
        try:
            while line := (await r.readline()).decode(errors="replace").strip():
                cmd = line.upper()
                if cmd.startswith("RCPT TO:"):
                    to.append(line[8:].split()[0].strip("<>"))
                if cmd == "DATA":
                    say("354 go")
                    raw = (await r.readuntil(b"\r\n.\r\n"))[:-5]
                    m = message_from_bytes(raw, policy=policy.default)
                    self.box.append({"to": to, "subject": str(m["Subject"]), "text": m.get_content(), "raw": raw.decode(errors="replace"), "at": time.strftime("%H:%M:%S")})
                    to = []
                say("221 bye" if cmd == "QUIT" else "250 ok")
                await w.drain()
                if cmd == "QUIT":
                    break
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        w.close()
