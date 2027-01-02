"""AI 网关（模型接入层）：OpenAI 兼容入口，做 C1 输入检测和 C4 输出管控。

应用只需要把 base_url 改成网关地址、把 key 换成网关发的应用 key。
"""
import copy
import json
import re
import time
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse, StreamingResponse

from ..common import BodyLimit, from_source, loads, make_traceparent, trace_id_from
from ..credentials import CredentialError
from ..detection.client import DetectionOversize, DetectionUnavailable
from ..identity import Identity, IdentityError, classify
from ..policy import files
from ..policy.evaluate import RANK, Ctx, apply_content, blocking, keywords_of, masked_excerpt, mode_of, scope_matches
from ..policy.files import RULE as FILE_RULE
from .runtime import GatewayTenants, Runtime, summarize_hits
from .slots import keep_json

INDIRECT_ONLY = {"indirect_injection", "hidden_text", "malicious_link"}
# 系统提示里只认这两类：肉眼看不见的字符和外传链接。“忽略之前的指令”这类话在正常的系统提示里很常见（教模型怎么拒绝），不能算
SYSTEM_ONLY = {"hidden_text", "malicious_link"}
# 流式输出时，一串连续字符最多扣留多长。JWT 常有一两千字
MAX_TOKEN_RUN = 4096
# 私钥是多行的，从开头一直扣到结尾
MAX_KEY_RUN = 9000
_KEY_START = re.compile(r"-----BEGIN [A-Z ]{0,40}(?:-{0,5}$|PRIVATE KEY-----)")


def err(status: int, message: str, code: str) -> JSONResponse:
    return JSONResponse({"error": {"message": message, "type": "aigs_error", "code": code}}, status)


def _slots(messages: list) -> tuple[list[tuple[dict, str, str]], bool]:
    """取出所有文本位置：(容器, 键, 角色)。返回是否含有未检测的图片或音频。"""
    slots, unchecked = [], False
    for m in messages:
        role = m.get("role", "")
        content = m.get("content")
        if isinstance(content, str):
            slots.append((m, "content", role))
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    slots.append((part, "text", role))
                else:
                    unchecked = True
        for call in m.get("tool_calls") or []:
            fn = call.get("function") if isinstance(call, dict) else None
            if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                slots.append((fn, "arguments", role))
    return slots, unchecked


def _tool_texts(body: dict) -> list[tuple[dict, str, str]]:
    """请求里自带的工具说明。模型一样会读到，按系统提示处理。"""
    found = []

    def walk(node):
        for k, v in node.items() if isinstance(node, dict) else ():
            if k == "description" and isinstance(v, str):
                found.append((node, k, "system"))
            else:
                walk(v)
        for v in node if isinstance(node, list) else ():
            walk(v)
    walk(body.get("tools") or [])
    walk(body.get("functions") or [])
    return found


def _relevant(finding: dict, role: str) -> bool:
    """系统提示和模型自己的历史回答不算用户注入；间接注入只看工具结果和检索内容。"""
    cat = finding["category"]
    if cat.split(".")[0] in ("pii", "secret", "internal", "dlp", "code", "business", "external_link"):
        return True
    if role in ("system", "developer"):
        return cat in SYSTEM_ONLY
    if role == "assistant":
        return False
    return role != "user" or cat not in INDIRECT_ONLY


def _question(body: dict) -> str:
    """最后一条用户消息里的文字，已经打过码。检查输出时给检测模型作参考。"""
    m = next((m for m in reversed(body["messages"]) if m.get("role") == "user"), {})
    c = m.get("content")
    return c if isinstance(c, str) else "\n".join(p["text"] for p in c if isinstance(p, dict) and isinstance(p.get("text"), str)) if isinstance(c, list) else ""


class StreamScanner:
    """流式输出检测：滑动窗口加扣留。

    扣住窗口末尾的重叠部分，并且不在一串连续的字母数字中间切开，这样证件号、密钥不会先放出前半截。
    """

    def __init__(self, gw: "AIGateway", ctx: Ctx, on_failure: str):
        self.gw, self.ctx, self.on_failure = gw, ctx, on_failure
        s = gw.rt.settings
        dlp = gw.rt.policy.bundle.dlp or {}  # 客户在 DLP 页面设的窗口，优先于部署时的默认值
        self.window = dlp.get("window") or s.stream_window
        self.overlap = min(dlp.get("overlap") or s.stream_overlap, self.window - 1)
        self.tail, self.pending, self.full = "", "", ""
        self.hits: dict[str, dict] = {}
        self.findings: list[dict] = []
        self.languages: set[str] = set()
        self.stopped = False
        self.failure = ""
        self.shadow_hits: dict[str, dict] = {}

    def _merge(self, hits: list[dict]):
        for h in hits:
            old = self.hits.get(h["rule_id"])
            if old:
                old["count"] += h["count"]
                old["categories"] = sorted({*old["categories"], *h["categories"]})
            else:
                self.hits[h["rule_id"]] = h

    async def push(self, text: str) -> str:
        if self.stopped:
            return ""
        self.pending += text
        self.full += text
        return await self._scan(False) if len(self.pending) >= self.window else ""

    async def finish(self) -> str:
        return "" if self.stopped or not self.pending else await self._scan(True)

    def _safe_cut(self, cut: int) -> int:
        """往回找一个不会把密钥、卡号、账号切成两半的位置。"""
        text, run = self.pending, cut
        while run > 0:
            ch = text[run - 1]
            if ch.isascii() and not ch.isspace():
                run -= 1
            elif ch == " " and (m := re.search(r"[!-~]+$", text[max(run - 41, 0):run - 1])) and re.search(r"\d", m.group()) and (run == cut or re.match(r"[!-~]*\d", text[run:run + 40])):
                run -= 1  # 卡号、账号常按四位一组用空格隔开
            else:
                break
        if cut - run <= MAX_TOKEN_RUN:
            cut = run
        for m in _KEY_START.finditer(text):
            if "-----END" not in text[m.end():] and len(text) - m.start() < MAX_KEY_RUN:
                cut = min(cut, m.start())
        return cut

    async def _scan(self, final: bool) -> str:
        segment, base = self.tail + self.pending, len(self.tail)
        rules = self.gw.rt.policy.rules
        words = keywords_of(self.gw.rt.policy.all_rules, "C4", self.ctx)
        self.overlap = max(self.overlap, *(len(w) for w in words), getattr(self.gw.rt.detection, "reach", 0), 0)  # 关键词比重叠还长时，会先放出前半截
        try:
            data = await self.gw.rt.detection.detect([segment], ["sensitive", "injection"], words, strict=self.on_failure == "closed", prompt=self.ctx.prompt)
            item = data["items"][0]
        except DetectionUnavailable as e:
            self.failure = str(e)
            if self.on_failure == "closed" or isinstance(e, DetectionOversize) and blocking(rules, "C4", self.ctx):
                self.stopped = True
                return ""
            out, self.tail, self.pending = self.pending, (self.tail + self.pending)[-self.overlap:], ""
            return out
        self.languages |= set(item["languages"])
        fresh = [f for f in item["findings"] if f["end"] > base]
        for r in self.gw.rt.shadow.rules("content", "C4"):
            if r.enabled:
                for h in apply_content([r], "C4", self.ctx, [segment], [{"findings": fresh}]).hits:
                    self.shadow_hits[r.id] = h
        whole = apply_content(rules, "C4", self.ctx, [segment], [{"findings": fresh}])
        if RANK[whole.action] >= RANK["strip"]:
            self._merge(whole.hits)
            self.findings += fresh
            self.stopped = True
            return ""
        cut = len(self.pending)
        if not final:
            cut = self._safe_cut(max(len(self.pending) - self.overlap, 0))
            for f in sorted(fresh, key=lambda f: -f["start"]):
                if f["start"] - base < cut < f["end"] - base and f["end"] - f["start"] < 2000:
                    cut = max(f["start"] - base, 0)
        if cut == 0:
            return ""
        clipped = [
            {**f, "start": max(f["start"] - base, 0), "end": min(f["end"] - base, cut)}
            for f in fresh if f["start"] - base < cut
        ]
        release = self.pending[:cut]
        res = apply_content(rules, "C4", self.ctx, [release], [{"findings": clipped}])
        self._merge(res.hits)
        self.findings += clipped
        self.tail = (self.tail + release)[-self.overlap:] if self.overlap else ""
        self.pending = self.pending[cut:]
        return res.texts[0]


class AIGateway:
    def __init__(self, rt: Runtime, upstream_transport=None):
        self.rt = rt
        self.upstream = httpx.AsyncClient(timeout=httpx.Timeout(120, connect=5), transport=upstream_transport)

    def _event(self, app, ident: Identity, trace: str, model: str, checkpoint: str, **kw):
        hits = kw.pop("hits", [])
        original = kw.pop("original", "")
        if original and hits and app.keep_original_days:
            kw |= {"_original": original}
        top = summarize_hits(hits)
        decision = kw.pop("decision", "allow")
        if "effect" not in kw:
            kw["effect"] = "passed"
        return self.rt.audit.emit(
            event_type="checkpoint", trace_id=trace, app_id=app.id, agent_id="", user_id=ident.user_id,
            user_name=ident.user_name, department=ident.department, identity_path=ident.path, identity_basis=ident.basis,
            delegation=ident.delegation(), model=model, credential_ref=app.credential_ref, checkpoint=checkpoint,
            destination=app.destination if checkpoint == "C4" else "model", data_level=app.data_level,
            decision=decision, hits=hits, policy_revision=self.rt.policy.bundle.revision, **{**top, **kw},
        )

    async def check_input(self, app, ident, trace, body, ctx) -> tuple[dict, str]:
        """返回（可转发的请求体, 拦截事件编号）。观察和告警模式只记录，请求体原样返回。"""
        rules = self.rt.policy.rules
        out = copy.deepcopy(body)
        slots, unchecked = _slots(out["messages"])
        slots += _tool_texts(out)
        texts = [c[k] for c, k, _ in slots]
        joined = "\n".join(texts)
        note = "含未检测的图片或音频" if unchecked else ""
        t0 = time.perf_counter()
        try:
            data = await self.rt.detection.detect(texts, ["sensitive", "injection", "indirect"], keywords_of(self.rt.policy.all_rules, "C1", ctx), strict=app.on_failure == "closed",
                                                  external=[role in ("tool", "function") for _, _, role in slots])
        except DetectionUnavailable as e:
            closed = app.on_failure == "closed" or isinstance(e, DetectionOversize) and blocking(rules, "C1", ctx)
            eid = self._event(
                app, ident, trace, body.get("model", ""), "C1", decision="deny" if closed else "allow",
                effect="fail_closed" if closed else "fail_open", detection_status="unavailable", detail=str(e),
                content_hash=self.rt.audit.content_hash(joined), latency_ms=round((time.perf_counter() - t0) * 1000, 1),
            )
            return body, eid if closed else ""
        items = data["items"]
        for item, (_, _, role) in zip(items, slots, strict=True):
            item["findings"] = [f for f in item["findings"] if _relevant(f, role)]
        res = apply_content(rules, "C1", ctx, texts, items)
        self.rt.shadow.content("C1", ctx, trace, texts, items, res.hits)
        langs = sorted({x for it in items for x in it["languages"]})
        odd = [x for x, how in self.rt.uncovered(langs).items() if how != "pass"]
        for rid, why in (("c1.language", f"没有语言包的语言：{'、'.join(odd)}" if odd else ""), (FILE_RULE, files.scan(out["messages"], self.rt.policy.files))):
            if not why:
                continue
            rule = self.rt.policy.builtin.get(rid)
            if rule and rule.enabled:
                mode = mode_of(rule, ctx)
                res.hits.append({"rule_id": rid, "rule_name": rule.name, "rule_version": rule.version, "mode": mode, "action": "deny", "enforced": mode == "block", "severity": rule.severity, "count": 1, "categories": [rid], "labels": [why]})
                res.policy_action = "deny"
                res.action = "deny" if mode == "block" else res.action
        denied = RANK[res.action] >= RANK["strip"]
        for (container, key, _), text in zip(slots, res.texts, strict=True):
            container[key] = keep_json(container[key], text) if key == "arguments" else text
        focus = next((i for i, it in enumerate(items) if it["findings"]), len(texts) - 1 if texts else None)
        eid = self._event(
            app, ident, trace, body.get("model", ""), "C1", hits=res.hits,
            decision={"log": "allow", "redact": "redact"}.get(res.policy_action, "deny"),
            effect="blocked" if denied else "modified" if res.action == "redact" else "passed",
            detection_status=data["status"], detail=note, content_hash=self.rt.audit.content_hash(joined), original=joined,
            excerpt=masked_excerpt(texts[focus], items[focus]["findings"]) if focus is not None and res.hits else "",
            languages=langs,
            latency_ms=round((time.perf_counter() - t0) * 1000, 1),
        )
        return out, eid if denied else ""

    def _say(self, app, ident, eid: str) -> str:
        """拦截提示。给员工看的带上申诉编号和链接，不写命中了什么；给外部客户看的不带。"""
        url = self.rt.settings.console_url
        if not (eid and url and ident.user_id and app.destination == "employee"):
            return app.block_message
        return f"{app.block_message}\n如果是误拦，可以申诉：{url}/#/mine/{eid[:12]}（编号 {eid[:12]}）"

    def _blocked_body(self, app, ident, model: str, eid: str = "") -> dict:
        return {
            "id": "chatcmpl-aigs-" + uuid.uuid4().hex[:16], "object": "chat.completion", "created": int(time.time()), "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": self._say(app, ident, eid)}, "finish_reason": "content_filter"}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        }

    async def _blocked_stream(self, app, ident, model: str, eid: str):
        base = {"id": "chatcmpl-aigs-" + uuid.uuid4().hex[:16], "object": "chat.completion.chunk", "created": int(time.time()), "model": model}
        yield _sse({**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": self._say(app, ident, eid)}, "finish_reason": None}]})
        yield _sse({**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "content_filter"}]})
        yield b"data: [DONE]\n\n"

    async def check_output(self, app, ident, trace, model, ctx, data: dict) -> tuple[dict, str]:
        rules = self.rt.policy.rules
        out = copy.deepcopy(data)
        slots = []
        for ch in out.get("choices", []):
            msg = ch.get("message") or {}
            slots += [(msg, k) for k in ("content", "reasoning_content", "refusal") if isinstance(msg.get(k), str)]
            slots += [(c["function"], "arguments") for c in msg.get("tool_calls") or [] if isinstance((c.get("function") or {}).get("arguments"), str)]
        texts = [c[k] for c, k in slots]
        t0 = time.perf_counter()
        try:
            det = await self.rt.detection.detect(texts, ["sensitive", "injection"], keywords_of(self.rt.policy.all_rules, "C4", ctx), strict=app.on_failure == "closed", prompt=ctx.prompt)
        except DetectionUnavailable as e:
            closed = app.on_failure == "closed" or isinstance(e, DetectionOversize) and blocking(rules, "C4", ctx)
            self._event(app, ident, trace, model, "C4", decision="deny" if closed else "allow",
                        effect="fail_closed" if closed else "fail_open", detection_status="unavailable", detail=str(e),
                        content_hash=self.rt.audit.content_hash("\n".join(texts)))
            return (self._blocked_body(app, ident, model), "blocked") if closed else (data, "fail_open")
        res = apply_content(rules, "C4", ctx, texts, det["items"])
        self.rt.shadow.content("C4", ctx, trace, texts, det["items"], res.hits)
        denied = RANK[res.action] >= RANK["strip"]
        for (container, key), text in zip(slots, res.texts, strict=True):
            container[key] = keep_json(container[key], text) if key == "arguments" else text
        focus = next((i for i, it in enumerate(det["items"]) if it["findings"]), None)
        effect = "blocked" if denied else "modified" if res.action == "redact" else "passed"
        eid = self._event(
            app, ident, trace, model, "C4", hits=res.hits, decision={"log": "allow", "redact": "redact"}.get(res.policy_action, "deny"),
            effect=effect, detection_status=det["status"], content_hash=self.rt.audit.content_hash("\n".join(texts)), original="\n".join(texts),
            excerpt=masked_excerpt(texts[focus], det["items"][focus]["findings"]) if focus is not None and res.hits else "",
            languages=sorted({x for it in det["items"] for x in it["languages"]}),
            latency_ms=round((time.perf_counter() - t0) * 1000, 1),
        )
        return (self._blocked_body(app, ident, model, eid), effect) if denied else (out, effect)

    async def stream(self, app, ident, trace, model, ctx, resp: httpx.Response):
        scanners: dict[tuple[int, str], StreamScanner] = {}
        calls: dict[int, list[dict]] = {}
        last: dict = {"id": "chatcmpl-aigs", "object": "chat.completion.chunk", "created": int(time.time()), "model": model}
        stopped = False

        def chunk(index: int, delta: dict, finish=None) -> bytes:
            return _sse({**last, "choices": [{"index": index, "delta": delta, "finish_reason": finish}]})

        def halted() -> list[bytes]:
            return [chunk(0, {"content": "\n" + app.block_message}), chunk(0, {}, "content_filter"), b"data: [DONE]\n\n"]

        async def drain(index: int) -> list[bytes]:
            """一路输出结束：放出扣留的尾巴，再整段检查攒下来的工具调用参数。"""
            out = []
            for (i, fld), sc in scanners.items():
                if i == index and (text := await sc.finish()):
                    out.append(chunk(index, {fld: text}))
            held = calls.pop(index, [])
            if held:
                args: dict[int, str] = {}
                for d in held:
                    for c in d:
                        args[c.get("index", 0)] = args.get(c.get("index", 0), "") + ((c.get("function") or {}).get("arguments") or "")
                for n, text in args.items():
                    sc = scanners.setdefault((index, f"tool_call_{n}"), StreamScanner(self, ctx, app.on_failure))
                    sc.pending = sc.full = text
                    released = keep_json(text, await sc.finish())
                    if sc.stopped:
                        return out
                    if released != text:
                        # 参数被脱敏：把整段参数放进第一片，其余片清空
                        first = True
                        for d in held:
                            for c in d:
                                if c.get("index", 0) == n and c.get("function") is not None:
                                    c["function"]["arguments"] = released if first else ""
                                    first = False
                out += [chunk(index, {"tool_calls": d}) for d in held]
            return out

        try:
            async for line in resp.aiter_lines():
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if payload == "[DONE]":
                    break
                try:
                    data = json.loads(payload)
                except ValueError:
                    continue
                last = {k: v for k, v in data.items() if k not in ("choices", "usage")} or last
                if not data.get("choices"):
                    yield _sse(data)
                    continue
                for ch in data["choices"]:
                    index, delta = ch.get("index", 0), dict(ch.get("delta") or {})
                    for fld in ("content", "reasoning_content", "refusal"):
                        if isinstance(delta.get(fld), str) and delta[fld]:
                            sc = scanners.setdefault((index, fld), StreamScanner(self, ctx, app.on_failure))
                            delta[fld] = await sc.push(delta[fld])
                            if not delta[fld]:
                                del delta[fld]
                    if delta.get("tool_calls"):
                        calls.setdefault(index, []).append(delta.pop("tool_calls"))
                    parts = await drain(index) if ch.get("finish_reason") else []
                    if any(s.stopped for s in scanners.values()):
                        stopped = True
                        break
                    if delta:
                        yield chunk(index, delta)
                    for p in parts:
                        yield p
                    if ch.get("finish_reason"):
                        yield chunk(index, {}, ch["finish_reason"])
                if stopped:
                    break
            if not stopped:
                for index in {i for i, _ in scanners} | set(calls):
                    for p in await drain(index):
                        yield p
                stopped = any(s.stopped for s in scanners.values())
            for p in halted() if stopped else [b"data: [DONE]\n\n"]:
                yield p
        finally:
            await resp.aclose()
            hits = [h for s in scanners.values() for h in s.hits.values()]
            failure = next((s.failure for s in scanners.values() if s.failure), "")
            for r in self.rt.shadow.rules("content", "C4"):
                if scope_matches(r.scope, ctx):
                    self.rt.shadow.judge(r, ctx, trace, [s.shadow_hits[r.id] for s in scanners.values() if r.id in s.shadow_hits], hits)
            worst = max((h["action"] for h in hits), key=RANK.__getitem__, default="log")
            first = next((s for s in scanners.values() if s.hits), None)
            modified = any(h["enforced"] and h["action"] == "redact" for h in hits)
            self._event(
                app, ident, trace, model, "C4", hits=hits, decision={"log": "allow", "redact": "redact"}.get(worst, "deny"),
                effect=("fail_closed" if failure and not hits else "blocked") if stopped else "fail_open" if failure else "modified" if modified else "passed",
                detection_status="unavailable" if failure else "ok", detail=failure or ("流式输出已截断" if stopped else "流式输出"),
                content_hash=self.rt.audit.content_hash("\n".join(s.full for s in scanners.values())), original="\n".join(s.full for s in scanners.values()),
                excerpt=_stream_excerpt(first), languages=sorted({x for s in scanners.values() for x in s.languages}),
            )


def _stream_excerpt(sc: StreamScanner | None) -> str:
    """流式片段的偏移是相对窗口的，摘要只写命中类别，不拼原文。"""
    return "命中：" + "、".join(sorted({f["category"] for f in sc.findings})) if sc else ""


def _sse(obj: dict) -> bytes:
    return f"data: {json.dumps(obj, ensure_ascii=False)}\n\n".encode()


def create_app(rt: Runtime | None = None, upstream_transport=None) -> GatewayTenants:
    return GatewayTenants("ai-gateway", rt or Runtime("ai-gateway"), lambda r: tenant_app(r, upstream_transport))


def tenant_app(rt: Runtime, upstream_transport=None) -> FastAPI:
    gw = AIGateway(rt, upstream_transport)

    @asynccontextmanager
    async def lifespan(_):
        await rt.start()
        yield
        await rt.stop()
        await gw.upstream.aclose()

    app = FastAPI(title="AIGS AI 网关", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(BodyLimit)
    app.state.gw = gw

    @app.get("/healthz")
    def healthz():
        return rt.health()

    @app.get("/readyz")
    def readyz():
        return JSONResponse(*rt.ready())

    def auth(authorization: str):
        key = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        target = rt.app_for_key(key)
        if not target:
            return None, err(401, "应用 key 不正确", "invalid_api_key")
        if target.status == "suspended":
            return None, err(403, "该应用已被暂停", "app_suspended")
        return target, None

    async def upstream_headers(target, trace) -> tuple[dict, str]:
        cred = await rt.credentials.get(target.credential_ref)
        return {"traceparent": make_traceparent(trace), **({"Authorization": f"Bearer {cred}"} if cred else {})}, cred

    @app.get("/v1/models")
    async def models(request: Request, authorization: str = Header("")):
        target, bad = auth(authorization)
        if bad:
            return bad
        try:
            headers, _ = await upstream_headers(target, trace_id_from(request.headers))
            r = await gw.upstream.get(target.upstream_base_url.rstrip("/") + "/models", headers=headers)
            return JSONResponse(r.json(), r.status_code)
        except (httpx.HTTPError, ValueError):
            return err(502, "模型服务不可用", "upstream_error")

    @app.post("/v1/chat/completions")
    async def chat(request: Request, authorization: str = Header(""), x_aigs_user_token: str = Header("")):
        target, bad = auth(authorization)
        if bad:
            return bad
        try:
            body = loads(await request.body())
        except ValueError:
            return err(400, "请求体不是合法的 JSON", "invalid_request")
        if not isinstance(body, dict) or not isinstance(body.get("messages"), list) or not all(isinstance(m, dict) for m in body["messages"]):
            return err(400, "缺少 messages", "invalid_request")
        try:
            ident = await classify(rt.verifier, f"Bearer {x_aigs_user_token}" if x_aigs_user_token else "", "")
        except IdentityError as e:
            return err(401, str(e), "invalid_user_token")
        if not x_aigs_user_token and target.require_user_token:
            # 不带员工令牌就查不了他的角色和吊销状态。应用 key 泄露后，不能靠省掉这个头绕过去
            return err(401, "这个应用要求带上员工令牌（X-AIGS-User-Token）", "user_token_required")
        if not x_aigs_user_token:
            ident = Identity(path="nhi", basis="只带应用 key，未提供用户令牌")
        trace = trace_id_from(request.headers)
        model = str(body.get("model", ""))
        who = {"user": ident.user_id, "posture": rt.policy.posture}
        ctx = Ctx(app=target.id, user_roles=ident.user_roles, destination="model", **who)
        out_headers = {"x-aigs-trace-id": trace}
        source = request.client.host if request.client else ""
        if reason := rt.revoked(ident):
            gw._event(target, ident, trace, model, "C1", decision="deny", effect="blocked", detail=reason, severity="high", source=source)
            return err(401, "登录已失效，请重新登录", "user_token_revoked")
        if rt.blocked_task(trace):
            gw._event(target, ident, trace, model, "C1", decision="deny", effect="blocked", detail="这条会话已被阻断", severity="high", source=source)
            return err(403, "这个会话已被安全管理员阻断", "task_blocked")
        if not from_source(source, target.allowed_sources):
            rule = rt.policy.builtin.get("c0.unknown-source")
            mode = mode_of(rule, ctx) if rule and rule.enabled else "observe"
            if rule and rule.enabled:
                gw._event(target, ident, trace, model, "C0", decision="deny", effect="blocked" if mode == "block" else "passed", source=source,
                          detail=f"应用 key 来自 {source}，不在登记的来源里", hits=[{
                              "rule_id": rule.id, "rule_name": rule.name, "rule_version": rule.version, "mode": mode, "action": "deny", "enforced": mode == "block",
                              "severity": rule.severity, "count": 1, "categories": [rule.id], "labels": [f"来自 {source}"]}])
            if mode == "block":
                return err(403, "这个应用 key 不能在当前位置使用", "source_not_allowed")

        forward, blocked = await gw.check_input(target, ident, trace, body, ctx)
        if blocked:
            out_headers["x-aigs-event-id"] = blocked
            if body.get("stream"):
                return StreamingResponse(gw._blocked_stream(target, ident, model, blocked), media_type="text/event-stream", headers=out_headers)
            return JSONResponse(gw._blocked_body(target, ident, model, blocked), headers=out_headers)

        ctx = Ctx(app=target.id, user_roles=ident.user_roles, destination=target.destination, prompt=_question(forward), **who)
        url = target.upstream_base_url.rstrip("/") + "/chat/completions"
        try:
            headers, cred = await upstream_headers(target, trace)
            req = gw.upstream.build_request("POST", url, json=forward, headers=headers)
            resp = await gw.upstream.send(req, stream=True)
            if resp.status_code >= 400 or not body.get("stream"):
                await resp.aread()
        except CredentialError as e:
            gw._event(target, ident, trace, model, "C1", decision="deny", effect="blocked", detail=str(e), severity="high", source=source)
            return err(502, "访问模型所需的凭据暂时取不到", "credential_error")
        except httpx.HTTPError:
            return err(502, "模型服务不可用", "upstream_error")
        if resp.status_code >= 400:
            try:
                # 有的模型服务会在错误信息里带上收到的 key
                text = resp.text.replace(cred, "***") if cred else resp.text
                return JSONResponse(json.loads(text), resp.status_code, headers=out_headers)
            except ValueError:
                return err(502, "模型服务返回错误", "upstream_error")
        if body.get("stream"):
            return StreamingResponse(
                gw.stream(target, ident, trace, model, ctx, resp), media_type="text/event-stream",
                headers={**out_headers, "x-accel-buffering": "no", "cache-control": "no-cache"},
            )
        try:
            data = resp.json()
        except ValueError:
            return err(502, "模型服务返回的不是 JSON", "upstream_error")
        result, _ = await gw.check_output(target, ident, trace, model, ctx, data)
        return JSONResponse(result, headers=out_headers)

    @app.api_route("/v1/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
    def unsupported(path: str):
        # 明确拒绝而不是透传，否则换个接口就能绕过检测
        return err(404, f"网关暂不支持 /v1/{path}", "unsupported_endpoint")

    return app
