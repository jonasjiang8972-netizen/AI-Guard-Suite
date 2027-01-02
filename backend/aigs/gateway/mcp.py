"""MCP 网关（MCP 安全代理）：C0 准入、C2 授权与确认、出站检测（C4）、C3 返回检测。

同时支持 2026-07-28 版（每个请求独立、带 Mcp-Method/Mcp-Name 请求头）和更早的有会话版本。
授权判断一律以请求体为准（架构 §12）。
"""
import base64
import binascii
import copy
import hashlib
import json
import ssl
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from urllib.parse import quote, unquote

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from ..common import BodyLimit, from_source, loads, make_traceparent, now_iso, trace_id_from
from ..credentials import CredentialError, auth_headers
from ..detection.client import DetectionOversize, DetectionUnavailable
from ..identity import Identity, IdentityError, classify
from ..policy import argcheck, files
from ..policy.evaluate import (
    RANK,
    Ctx,
    apply_content,
    blocking,
    evaluate_grants,
    filter_fields,
    get_arg,
    keywords_of,
    masked_excerpt,
    mode_of,
    scope_matches,
    try_json,
)
from ..policy.files import RULE as FILE_RULE
from ..policy.fingerprint import fingerprint, same_tool
from ..policy.models import Agent, Rule, Server, Tool
from ..sts import scope_of
from .runtime import GatewayTenants, Runtime, summarize_hits
from .shadow import observing
from .slots import Slots
from .taint import RULE as TAINT_RULE

MODERN = "2026-07-28"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
MAX_BODY = 4 * 1024 * 1024
MAX_RESPONSE = 16 * 1024 * 1024
NAMED = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
FORWARD = {
    "initialize", "ping", "server/discover", "tools/list", "tools/call", "resources/list", "resources/templates/list",
    "resources/read", "prompts/list", "prompts/get", "completion/complete", "logging/setLevel",
}
DENY_TEXT = "该操作未获授权，已被安全策略拦截。如需申诉，请提供编号 {id}。"
CONFIRM_TEXT = "该操作需要发起人本人确认后才能执行。确认编号 {id}，请在业务界面或控制台确认后重试。"
UNAVAILABLE_TEXT = "安全检查暂时不可用，该操作未执行。编号 {id}。"
CREDENTIAL_TEXT = "访问后端所需的凭据暂时取不到，该操作未执行。编号 {id}。"


def _fingerprint(pem: str) -> str:
    """入口带过来的客户端证书（转义过的 PEM）的 SHA-256。"""
    try:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(unquote(pem))).hexdigest()
    except ValueError:
        return ""


ATTACKS = {"injection", "jailbreak", "privilege_claim", "indirect_injection", "hidden_text", "malicious_link", "guard"}
DROPPED_TEXT = "[AIGS：返回内容未通过安全检查，已移除]"


class UpstreamError(Exception):
    pass


def scrub(v, secrets: list[str]):
    """后端如果把收到的凭据原样写进返回内容，在这里抹掉，不让 Agent 拿到。"""
    if isinstance(v, str):
        for s in secrets:
            v = v.replace(s, "***")
        return v
    if isinstance(v, dict):
        return {scrub(k, secrets): scrub(x, secrets) for k, x in v.items()}
    return [scrub(x, secrets) for x in v] if isinstance(v, list) else v


def rpc_error(rid, code: int, message: str, status: int = 200, headers=None) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}, status, headers=headers)


def decode_header(v: str) -> str:
    if v.startswith("=?base64?") and v.endswith("?="):
        try:
            return base64.b64decode(v[9:-2], validate=True).decode()
        except (binascii.Error, UnicodeDecodeError) as e:
            raise ValueError("请求头编码不正确") from e
    return v


def check_headers(headers, body: dict) -> str | None:
    """核对请求头与请求体，不一致返回原因。防止改请求头绕过按请求头路由的设备。"""
    params = body.get("params") if isinstance(body.get("params"), dict) else {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    hv, bv = headers.get("mcp-protocol-version"), meta.get(META_VERSION)
    if bv is not None and not isinstance(bv, str):
        return "请求体里的协议版本必须是字符串"
    modern = (hv or "") >= MODERN or (bv or "") >= MODERN
    if modern and hv != bv:
        return "MCP-Protocol-Version 与请求体不一致"
    want = {"mcp-method": body["method"]}
    if body["method"] in NAMED:
        want["mcp-name"] = params.get(NAMED[body["method"]])
    for name, value in want.items():
        got = headers.get(name)
        if got is None:
            if modern:
                return f"缺少请求头 {name}"
            continue
        try:
            got = decode_header(got)
        except ValueError as e:
            return str(e)
        if got != value:
            return f"请求头 {name} 与请求体不一致"
    return None


NOT_ALLOWED = "此 Agent 没有登记使用该服务"
TOOL_KEYS = {"name", "title", "description", "inputSchema", "outputSchema", "annotations", "icons", "execution"}


def bare_schema(node):
    """去掉 JSON Schema 里给人看的文字，校验规则不变。properties 下面的是字段名，不能当成说明删掉。"""
    if isinstance(node, list):
        return [bare_schema(x) for x in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for k, v in node.items():
        if k in ("description", "title", "$comment", "examples", "default", "_meta"):
            continue
        out[k] = {n: bare_schema(x) for n, x in v.items()} if k in ("properties", "$defs", "definitions", "patternProperties") and isinstance(v, dict) else v if k in ("enum", "const", "required") else bare_schema(v)
    return out


class MCPGateway:
    def __init__(self, rt: Runtime, upstream_transport=None):
        self.rt = rt
        self.http = httpx.AsyncClient(timeout=httpx.Timeout(60, connect=5), transport=upstream_transport)
        self.verified: dict[str, tuple[float, int, dict[str, dict]]] = {}
        self.reported: dict[tuple[str, str], str] = {}
        self.rates: dict[str, deque] = {}  # 外部方最近一分钟的调用，每个网关实例各算各的

    # ---------- 上游通信 ----------

    async def _headers(self, c: "Call", method: str = "") -> dict:
        """只转发协议需要的请求头。员工令牌不透传给下游（MCP 授权规范），按服务的接入档位换成标注或子令牌。"""
        server, ident = c.server, c.ident
        h = {k: v for k, v in c.request.headers.items() if k.startswith("mcp-")}
        h |= {"content-type": "application/json", "accept": "application/json, text/event-stream", "traceparent": make_traceparent(c.trace)}
        if server.token_tier != "observe":
            if ident.user_id:
                h["x-aigs-user"] = quote(ident.user_id)
            if c.agent_label:
                h["x-aigs-agent"] = quote(c.agent_label)
        if server.token_tier == "exchange":
            token = self.rt.sts.exchange(ident, server.audience or server.upstream_url, scope_of(method or c.body["method"], c.tool_name))
            if not token:
                raise CredentialError("请求里没有员工或 Agent 身份，换不出子令牌")
            c.hide = [token]
            return h | {"authorization": f"Bearer {token}"}
        if cred := await self.rt.credentials.get(c.credential_ref):
            extra = auth_headers(server, cred)
            h |= extra
            # Basic 还要抹掉编码后的值和单独的密码。太短的值会误伤正常内容，不处理
            c.hide = [x for x in {cred, *(v.split(" ")[-1] for v in extra.values()), cred.partition(":")[2] if server.credential_style == "basic" else ""} if len(x) >= 8]
        return h

    async def _ask(self, c: "Call", headers: dict, body: dict) -> tuple[int, dict | None, dict]:
        status, msg, back = await self._send(c.server, headers, body)
        return status, scrub(msg, c.hide) if c.hide and msg else msg, back

    async def _send(self, server: Server, headers: dict, body: dict) -> tuple[int, dict | None, dict]:
        """发一条消息，返回（状态码, JSON-RPC 响应, 要带回的响应头）。上游用 SSE 时读到最终响应为止。"""
        try:
            async with self.http.stream("POST", server.upstream_url, json=body, headers=headers) as r:
                back = {"mcp-session-id": r.headers["mcp-session-id"]} if "mcp-session-id" in r.headers else {}
                if "id" not in body:
                    return r.status_code, None, back
                if r.headers.get("content-type", "").startswith("text/event-stream"):
                    buf, size = [], 0
                    async for line in r.aiter_lines():
                        size += len(line)
                        if size > MAX_RESPONSE:
                            raise UpstreamError("返回内容过大")
                        if line.startswith("data:"):
                            buf.append(line[5:].lstrip(" "))
                        elif not line and buf:
                            msg = json.loads("\n".join(buf))
                            buf = []
                            if "method" in msg and "id" in msg:
                                raise UpstreamError("MCP 服务在处理过程中向客户端发起请求，网关暂不支持")
                            if msg.get("id") == body["id"] and "method" not in msg:
                                return r.status_code, msg, back
                    raise UpstreamError("MCP 服务没有返回结果")
                raw = b""
                async for part in r.aiter_bytes():
                    raw += part
                    if len(raw) > MAX_RESPONSE:
                        raise UpstreamError("返回内容过大")
                if not raw:
                    raise UpstreamError(f"MCP 服务返回 {r.status_code}")
                msg = loads(raw if isinstance(raw, bytes) else raw.encode())
                if not isinstance(msg, dict) or "result" not in msg and "error" not in msg:
                    raise UpstreamError("MCP 服务返回的格式不正确")
                return r.status_code, msg, back
        except (httpx.HTTPError, ValueError) as e:
            raise UpstreamError("MCP 服务不可用或返回格式不正确") from e

    async def _live_tools(self, server: Server, headers: dict, body: dict) -> dict[str, dict]:
        """取上游当前的工具清单用于核对指纹。沿用本次调用的协议版本和会话。"""
        now = time.monotonic()
        rev = self.rt.policy.bundle.revision
        cached = self.verified.get(server.id)
        if cached and server.verify_interval_s > 0 and now - cached[0] < server.verify_interval_s and cached[1] == rev:
            return cached[2]
        h = {k: v for k, v in headers.items() if k != "mcp-name" and not k.startswith("mcp-param-")}
        if "mcp-method" in h:
            h["mcp-method"] = "tools/list"
        meta = (body.get("params") or {}).get("_meta")
        meta = {k: v for k, v in meta.items() if k.startswith("io.modelcontextprotocol/")} if isinstance(meta, dict) else None
        tools, cursor = {}, None
        for _ in range(50):
            params = ({"_meta": meta} if meta else {}) | ({"cursor": cursor} if cursor else {})
            _, msg, _ = await self._send(server, h, {"jsonrpc": "2.0", "id": f"aigs-{uuid.uuid4().hex}", "method": "tools/list", "params": params})
            if "result" not in msg:
                raise UpstreamError("无法核对工具清单")
            tools |= {t["name"]: t for t in msg["result"].get("tools", []) if isinstance(t, dict) and "name" in t}
            cursor = msg["result"].get("nextCursor")
            if not cursor:
                break
        self.verified[server.id] = (now, rev, tools)
        return tools

    # ---------- 审计 ----------

    def _event(self, c: "Call", checkpoint: str, decision: str, effect: str, hits=(), **kw) -> str:
        hits = list(hits)
        original = kw.pop("original", "")
        if original and hits and self._keeps_original(c):
            kw |= {"_original": original}
        return self.rt.audit.emit(
            event_type="checkpoint", trace_id=c.trace, checkpoint=checkpoint, decision=decision, effect=effect, hits=hits,
            app_id=c.agent.app_id if c.agent else "", agent_id=c.agent_label, user_id=c.ident.user_id, user_name=c.ident.user_name,
            department=c.ident.department, identity_path=c.ident.path, identity_basis=c.ident.basis, delegation=c.ident.delegation(),
            server=c.server_id, tool=c.tool_name, tool_fingerprint=c.tool.fingerprint if c.tool else "",
            credential_ref=c.credential_ref, token_tier=c.server.token_tier if c.server else "", source=c.source, data_level=c.server.data_level if c.server else "",
            policy_revision=self.rt.policy.bundle.revision, **({"partner": c.partner.id, "partner_name": c.partner.name} if c.partner else {}), **{**summarize_hits(hits), **kw},
        )

    def _keeps_original(self, c: "Call") -> bool:
        app = self.rt.policy.apps.get(c.agent.app_id) if c.agent else None
        return bool(app and app.keep_original_days)

    def _builtin(self, rule_id: str, c: "Call", label: str) -> tuple[dict, bool]:
        """内置规则（未登记、影子 Agent、默认拒绝等）命中。规则缺失时按阻断处理。"""
        rule = self.rt.policy.builtin.get(rule_id)
        c.builtin_hits[rule_id] = label
        if rule and not rule.enabled:
            return {}, False
        mode = mode_of(rule, c.ctx) if rule else "block"
        if mode == "block":
            c.builtin_enforced.add(rule_id)
        return {
            "rule_id": rule_id, "rule_name": rule.name if rule else rule_id, "rule_version": rule.version if rule else 0, "mode": mode,
            "action": "deny", "enforced": mode == "block", "severity": rule.severity if rule else "high", "count": 1,
            "categories": [rule_id], "labels": [label],
        }, mode == "block"

    def refuse(self, c: "Call", eid: str, text: str, decision: str = "deny", extra: dict | None = None) -> JSONResponse:
        """tools/call 用工具错误返回，Agent 能读懂并继续；其他方法用 JSON-RPC 错误。话术不暴露命中的规则。"""
        text = text.format(id=eid)
        if c.body.get("method") != "tools/call":
            return rpc_error(c.body.get("id"), -32000, text, 403 if c.modern else 200, c.out_headers)
        result = {"content": [{"type": "text", "text": text}], "isError": True,
                  "_meta": {"aigs/decision": decision, "aigs/event_id": eid, **(extra or {})}}
        if c.modern:
            result["resultType"] = "complete"
        return JSONResponse({"jsonrpc": "2.0", "id": c.body["id"], "result": result}, headers=c.out_headers)

    # ---------- 主流程 ----------

    async def handle(self, server_id: str, request: Request) -> Response:
        raw = await request.body()
        if len(raw) > MAX_BODY:
            return rpc_error(None, -32600, "请求体过大", 413)
        try:
            body = loads(raw)
        except ValueError:
            return rpc_error(None, -32700, "请求体不是合法的 JSON", 400)
        if not isinstance(body, dict) or not isinstance(body.get("method"), str):
            # 2025-03-26 版允许批量消息，网关不支持：逐条发送即可，批量会让一次授权覆盖多条调用
            return rpc_error(None, -32600, "只接受单条 JSON-RPC 请求", 400)
        method = body["method"]
        if "params" in body and not isinstance(body["params"], dict):
            return rpc_error(body.get("id"), -32602, "params 必须是对象", 400)
        if reason := check_headers(request.headers, body):
            return rpc_error(body.get("id"), -32020, f"Header mismatch: {reason}", 400)
        try:
            ident = await classify(self.rt.verifier, request.headers.get("authorization", ""), request.headers.get("x-aigs-agent-token", ""))
        except IdentityError as e:
            return rpc_error(body.get("id"), -32001, str(e), 401, {"www-authenticate": 'Bearer error="invalid_token"'})

        c = Call(self, server_id, request, body, ident)
        if method.startswith("notifications/") and "id" not in body:
            return await self._notification(c)
        if "id" not in body or not isinstance(body["id"], str | int):
            return rpc_error(None, -32600, "缺少请求编号", 400)
        if method not in FORWARD:
            return rpc_error(body["id"], -32601, f"网关暂不支持 {method}", 404 if c.modern else 200, c.out_headers)
        try:
            return await self._dispatch(c)
        finally:
            if method == "tools/call":
                self.rt.shadow.builtin(c.ctx, c.trace, c.builtin_hits, c.builtin_enforced)

    async def _dispatch(self, c: "Call") -> Response:
        body, method = c.body, c.body["method"]
        if refusal := self._admit(c) or self._may_read(c):
            return refusal
        try:
            if method == "tools/call":
                return await self._tools_call(c)
            if method == "tools/list":
                return await self._tools_list(c)
            status, msg, back = await self._ask(c, await self._headers(c), body)
            if "result" in msg and method in ("resources/read", "prompts/get") and (c.server.untrusted_content or c.server.external):
                await self.rt.taints.mark(c.agent_label, c.ident.user_id, c.server_id)
            if "result" in msg and method != "ping":
                refusal = await self._check_result(c, msg, quiet=method not in ("resources/read", "prompts/get"))
                if refusal:
                    return refusal
            return JSONResponse(msg, status, headers={**c.out_headers, **back})
        except UpstreamError as e:
            return rpc_error(body["id"], -32002, str(e), 502, c.out_headers)
        except CredentialError as e:
            # 原因里有凭据引用，只写进审计，不告诉 Agent
            return self.refuse(c, self._event(c, "C2", "deny", "blocked", detail=str(e), severity="high"), CREDENTIAL_TEXT)

    async def _notification(self, c: "Call") -> Response:
        if self._admit(c):
            return Response(status_code=403)
        try:
            status, _, back = await self._send(c.server, await self._headers(c), c.body)
        except (UpstreamError, CredentialError):
            return Response(status_code=502)
        return Response(status_code=status, headers={**c.out_headers, **back})

    def _admit(self, c: "Call") -> Response | None:
        """C0 服务准入和身份分流，所有方法都要过。"""
        if reason := self.rt.revoked(c.ident):
            return self.refuse(c, self._event(c, "C2", "deny", "blocked", detail=reason, severity="high"), DENY_TEXT)
        if self.rt.blocked_task(c.trace):
            return self.refuse(c, self._event(c, "C2", "deny", "blocked", detail="这条会话已被阻断", severity="high"), DENY_TEXT)
        if why := self._outsider(c):
            return self.refuse(c, self._event(c, "C0", "deny", "blocked", detail=why, severity="high"), DENY_TEXT)
        if not c.server:
            # 没登记就没有上游地址，任何模式都无法转发；记录后进入待登记清单
            hit, _ = self._builtin("c0.unregistered-server", c, "服务未登记")
            hit = hit or {"rule_id": "c0.unregistered-server", "rule_name": "未登记的 MCP 服务", "rule_version": 0, "mode": "block", "action": "deny",
                          "severity": "high", "count": 1, "categories": [], "labels": []}
            eid = self._event(c, "C0", "deny", "blocked", [{**hit, "enforced": True}], detail="服务未登记，网关没有它的地址，无法转发")
            return self.refuse(c, eid, DENY_TEXT)
        if c.server.status == "blocked":
            return self.refuse(c, self._event(c, "C0", "deny", "blocked", detail="服务已封禁", severity="high"), DENY_TEXT)
        if c.agent and c.agent.status != "active":
            why = "Agent 已下线" if c.agent.status == "retired" else "Agent 已被冻结"
            return self.refuse(c, self._event(c, "C2", "deny", "blocked", detail=why, severity="high"), DENY_TEXT)
        if c.agent and not from_source(c.source, c.agent.allowed_sources):
            hit, enforced = self._builtin("c0.unknown-source", c, f"来自 {c.source}")
            if hit:
                eid = self._event(c, "C0", "deny", "blocked" if enforced else "passed", [hit], detail=f"Agent 令牌来自 {c.source}，不在登记的来源里")
                if enforced:
                    return self.refuse(c, eid, DENY_TEXT)
        if c.server.status == "pending":
            hit, enforced = self._builtin("c0.unreviewed-server", c, "服务未审核")
            if hit:
                eid = self._event(c, "C0", "deny", "blocked" if enforced else "passed", [hit], detail="服务尚未审核通过")
                if enforced:
                    return self.refuse(c, eid, DENY_TEXT)
        if c.shadow:
            hit, enforced = self._builtin("c2.shadow-agent", c, "影子 Agent")
            if hit:
                eid = self._event(c, "C2", "deny", "blocked" if enforced else "passed", [hit], detail=c.ident.basis)
                if enforced:
                    return self.refuse(c, eid, DENY_TEXT)
        # 工具调用在后面连同参数一起判断，这里管其余方法
        if c.body["method"] != "tools/call" and c.agent and c.agent.allowed_servers and c.server_id not in c.agent.allowed_servers:
            return self._denied(c, NOT_ALLOWED)
        return None

    def _outsider(self, c: "Call") -> str:
        """外部方的 Agent：合作还在不在、从哪里来、证书、限流。和规则模式无关，这是准入不是检测。"""
        if not c.agent or not c.agent.partner_id:
            return ""
        p = self.rt.policy.partners.get(c.agent.partner_id)
        today = now_iso()[:10]
        if not p or p.status != "active":
            return "外部方已终止合作，或没有登记"
        if p.starts_on and today < p.starts_on or p.expires_on and today > p.expires_on:
            return f"不在和{p.name}的合同期内"
        if not from_source(c.source, p.allowed_sources):
            return f"来自 {c.source}，不在{p.name}登记的来源里"
        if p.cert_sha256:
            got = _fingerprint(c.request.headers.get("x-aigs-client-cert", "")) if self.rt.settings.trust_client_cert else ""
            if got not in p.cert_sha256:
                return f"客户端证书和{p.name}登记的对不上"
        if c.body["method"] == "tools/call" and not p.covers(c.server_id, str((c.body.get("params") or {}).get("name") or "")):
            return f"超出和{p.name}的合同范围"
        now = time.monotonic()
        q = self.rates.setdefault(p.id, deque())
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= p.per_minute:
            return f"{p.name}超过每分钟 {p.per_minute} 次"
        q.append(now)
        return ""

    def _denied(self, c: "Call", why: str) -> Response | None:
        """按“默认拒绝”规则当前的模式处理。"""
        hit, enforced = self._builtin("c2.default-deny", c, why)
        if not hit:
            return None
        eid = self._event(c, "C2", "deny", "blocked" if enforced else "passed", [hit], detail=f"{c.body['method']}：{why}")
        return self.refuse(c, eid, DENY_TEXT) if enforced else None

    def _may_read(self, c: "Call") -> Response | None:
        """资源和提示词模板不经过工具，没有逐项授权。至少要有这个服务上任意一个工具的授权，才能读。"""
        if not c.body["method"].startswith(("resources/", "prompts/", "completion/")):
            return None
        for r in self.rt.policy.rules:
            s = r.scope
            if r.kind != "tool_grant" or s.agents and c.ctx.agent not in s.agents or s.apps and c.ctx.app not in s.apps:
                continue
            if s.servers and c.server_id not in s.servers or s.tools and not any(t.startswith(c.server_id + "/") for t in s.tools):
                continue
            if ("*" in s.user_roles or set(s.user_roles) & set(c.ctx.user_roles)) if c.ctx.path == "delegated" else r.allow_autonomous:
                return None
        return self._denied(c, "没有这个服务上任何工具的授权")

    def _tool_problem(self, server: Server, live: dict | None, name: str, listed: bool = True) -> tuple[str, dict]:
        """返回（问题, 附加字段）。live 是上游当前的工具定义；listed=False 表示还没去上游读，只按登记判断。"""
        pinned = next((t for t in server.tools if t.name == name), None)
        if pinned and pinned.status == "blocked":
            return "blocked", {}
        snapshot = {"tool_snapshot": {"server": server.id, "tool": live}} if live else {}
        if not pinned:
            return "工具未登记", snapshot
        if live is None and listed:
            # 上游把工具从清单里拿掉，就核对不了它现在是什么样
            return "上游的工具清单里没有这个工具，无法核对", {}
        if live and not same_tool(live, pinned.fingerprint, pinned.fp_version):
            return "工具描述或参数与登记时不一致", snapshot
        if pinned.status == "pending":
            return "工具待审核", {}
        return "", {}

    async def _tools_list(self, c: "Call") -> Response:
        status, msg, back = await self._ask(c, await self._headers(c), c.body)
        if "result" in msg and isinstance(msg["result"].get("tools"), list):
            keep = []
            for t in msg["result"]["tools"]:
                if not isinstance(t, dict) or "name" not in t:
                    continue
                c.set_tool(str(t["name"]))
                problem, extra = self._tool_problem(c.server, t, c.tool_name)
                if problem == "blocked":
                    continue
                if problem:
                    hit, enforced = self._builtin("c0.tool-changed", c, problem)
                    fp = fingerprint(t)
                    # 同一处变化只报一次，Agent 每次连接都会拉清单
                    if hit and self.reported.get((c.server_id, c.tool_name)) != fp:
                        self.reported[(c.server_id, c.tool_name)] = fp
                        self._event(c, "C0", "deny", "blocked" if enforced else "passed", [hit], detail=problem, **extra)
                    if enforced:
                        continue
                if any(r.kind == "field_filter" and scope_matches(r.scope, c.ctx) and mode_of(r, c.ctx) == "block" for r in self.rt.policy.rules):
                    # 返回字段会被裁剪或打码，原来的返回结构声明不再成立，留着会让客户端校验失败
                    t.pop("outputSchema", None)
                # 只转发协议规定的字段。返回结构里的说明文字不进指纹，去掉，免得成为藏指令的地方
                t = {k: v for k, v in t.items() if k in TOOL_KEYS}
                if "outputSchema" in t:
                    t["outputSchema"] = bare_schema(t["outputSchema"])
                keep.append(t)
            msg["result"]["tools"] = keep
        return JSONResponse(msg, status, headers={**c.out_headers, **back})

    async def _tools_call(self, c: "Call") -> Response:
        t0 = time.perf_counter()
        params = c.body.get("params") or {}
        name, args = params.get("name"), params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(args, dict):
            return rpc_error(c.body["id"], -32602, "缺少工具名或参数格式不正确", 400, c.out_headers)
        c.set_tool(name)
        # 授权之前只拿"读清单"的子令牌去核对指纹，不能先把可调用的令牌交出去
        up = await self._headers(c, "tools/list")

        # C0：工具指纹
        problem, extra = self._tool_problem(c.server, None, name, listed=False)
        if not problem:
            live = (await self._live_tools(c.server, up, c.body)).get(name)
            problem, extra = self._tool_problem(c.server, live, name)
        if problem == "blocked":
            return self.refuse(c, self._event(c, "C0", "deny", "blocked", detail="工具已封禁", severity="high"), DENY_TEXT)
        if problem:
            hit, enforced = self._builtin("c0.tool-changed", c, problem)
            if hit:
                eid = self._event(c, "C0", "deny", "blocked" if enforced else "passed", [hit], detail=problem, **extra)
                if enforced:
                    return self.refuse(c, eid, DENY_TEXT)

        # 参数检测：用于审计摘要和出站规则
        args = copy.deepcopy(args)
        slots = Slots(args)
        texts = slots.values
        outbound = bool(c.tool and c.tool.outbound)
        octx = Ctx(**{**c.ctx.__dict__, "destination": c.tool.destination if outbound else ""})
        detected, failure, oversize = None, "", False
        try:
            data = await self.rt.detection.detect(slots.texts, ["sensitive", "injection", *(["indirect"] if c.partner else [])], keywords_of(self.rt.policy.all_rules, "C4", octx), strict=bool(c.tool and c.tool.on_failure == "closed"))
            detected = slots.localize(data["items"])
        except DetectionUnavailable as e:
            failure, oversize = str(e), isinstance(e, DetectionOversize)
        c.args_summary = _summarize(args, detected)
        if outbound and detected:
            slots.spare_recipients(detected)  # 放在摘要后面：审计里的地址仍然打码
        raw = json.dumps(args, sort_keys=True, ensure_ascii=False)
        c.args_hash, c.args_raw = self.rt.audit.content_hash(raw), raw if self._keeps_original(c) else ""

        # C2：参数里的攻击特征。放在授权前面，免得让员工去确认一个明显有问题的调用
        noted: list[dict] = []  # 命中了但没有拦的，记在授权那一条里
        langs = sorted({x for i in detected or [] for x in i["languages"]})
        checks = [("c2.partner-input", "；".join(sorted({f["label"] for i in detected or [] for f in i["findings"] if f["category"].split(".")[0] in ATTACKS and f["score"] >= 0.7})[:3]) if c.partner else ""),
                  (FILE_RULE, files.scan(args, self.rt.policy.files) if outbound or c.server.external else "")]
        for rid, why in checks:
            if why:
                hit, enforced = self._builtin(rid, c, why)
                if enforced:
                    return self.refuse(c, self._event(c, "C2", "deny", "blocked", [hit], detail=why, args_summary=c.args_summary, content_hash=c.args_hash, original=c.args_raw), DENY_TEXT)
                noted += _noted(hit)
        if bad := argcheck.scan(args):
            why = "；".join(f"参数 {k} {x}" for k, x in bad)
            hit, enforced = self._builtin("c2.dangerous-args", c, why)
            if enforced:
                return self.refuse(c, self._event(c, "C2", "deny", "blocked", [hit], detail=why, args_summary=c.args_summary, content_hash=c.args_hash, original=c.args_raw), DENY_TEXT)
            noted += _noted(hit)

        # C2：授权
        ms = lambda: round((time.perf_counter() - t0) * 1000, 1)  # noqa: E731
        common = {"args_summary": c.args_summary, "content_hash": c.args_hash, "original": c.args_raw}
        # 控制面按这个编号数一次任务里做了多少事。没带链路编号的 Agent，按它和发起人归在一起
        task = {"task": c.trace if c.request.headers.get("traceparent") else self.rt.taints.key(c.agent_label, c.ident.user_id), "outbound": outbound, "languages": langs}
        if c.agent and c.agent.allowed_servers and c.server_id not in c.agent.allowed_servers:
            decision, rule, reason = "deny", None, NOT_ALLOWED
        else:
            g = evaluate_grants(self.rt.policy.rules, c.ctx, args)
            decision, rule, reason = g.decision, g.rule, g.reason
            deny = self.rt.policy.builtin.get("c2.default-deny")
            live_mode = mode_of(rule, c.ctx) if rule else mode_of(deny, c.ctx) if deny and deny.enabled else "observe" if deny else "block"
            self.rt.shadow.grants(c.ctx, c.trace, args, {"allow": "pass", "confirm": "confirm", "deny": "stop"}[decision] if live_mode == "block" else "pass")
        ask = [x for x, how in self.rt.uncovered(langs).items() if how != "pass"]
        if ask and (decision == "allow" or live_mode != "block"):
            why, no = f"参数里有没有语言包的语言：{'、'.join(ask)}", any(self.rt.uncovered(ask)[x] == "block" for x in ask)
            hit, enforced = self._builtin("c1.language", c, why)
            if enforced:
                decision, rule, reason = "deny" if no else "confirm", self.rt.policy.builtin.get("c1.language"), why
            else:
                noted += _noted(hit)
        # 读过外部内容之后往外发：没有别的规则要求确认时，在这里要求
        taint = self.rt.policy.builtin.get(TAINT_RULE)
        if (outbound or c.tool and c.tool.high_risk) and self.rt.taints.on and (decision == "allow" or live_mode != "block"):
            came = await self.rt.taints.source(c.agent_label, c.ident.user_id)
            if came or came is None and c.tool.on_failure == "closed":
                why = f"之前读过外部内容（{came}）" if came else "问不到之前有没有读过外部内容"
                hit, enforced = self._builtin(TAINT_RULE, c, why)
                if enforced:
                    decision, rule, reason = "confirm", taint or Rule(id=TAINT_RULE, name="读过外部内容后往外发", checkpoint="C2", kind="builtin", mode="block"), why
                else:
                    noted += _noted(hit)


        def uninspected() -> Response | None:
            """没检查过又要求拒绝的，在核销确认凭证之前就拒绝，不浪费员工刚确认过的那一次。"""
            if detected is not None or not (c.tool and c.tool.on_failure == "closed" or oversize and outbound and blocking(self.rt.policy.rules, "C4", octx)):
                return None
            eid = self._event(c, "C2", "deny", "fail_closed", detail=failure, detection_status="unavailable", severity="high", latency_ms=ms(), **common)
            return self.refuse(c, eid, UNAVAILABLE_TEXT)

        if decision == "allow":
            self._event(c, "C2", "allow", "passed", noted, rule_id=rule.id, rule_name=rule.name, rule_version=rule.version,
                        mode=mode_of(rule, c.ctx), detail=reason, latency_ms=ms(), **common, **task)
        else:
            if rule:
                mode = mode_of(rule, c.ctx)
                hit = {"rule_id": rule.id, "rule_name": rule.name, "rule_version": rule.version, "mode": mode, "action": "deny",
                       "enforced": mode == "block", "severity": rule.severity, "count": 1, "categories": ["authorization"], "labels": [reason]}
                enforced = hit["enforced"]
            else:
                hit, enforced = self._builtin("c2.default-deny", c, reason)
            hits = ([hit] if hit else []) + noted
            if decision == "confirm" and enforced:
                if refusal := uninspected():
                    return refusal
                outcome = await self._confirmation(c, rule, reason, args, params)
                if outcome is not None:
                    return outcome
                self._event(c, "C2", "allow", "passed", hits, detail="发起人已确认", latency_ms=ms(), **common, **task)
            else:
                eid = self._event(c, "C2", decision, "blocked" if enforced else "passed", hits, detail=reason, latency_ms=ms(), **common, **task)
                if enforced:
                    return self.refuse(c, eid, DENY_TEXT)

        # C4：出站内容。检测引擎不可用时按工具的故障策略处理
        if refusal := uninspected():
            return refusal
        if outbound and detected is None:
            self._event(c, "C4", "allow", "fail_open", detail=failure, detection_status="unavailable", destination=octx.destination, **common)
        elif outbound:
            res = apply_content(self.rt.policy.rules, "C4", octx, texts, detected)
            self.rt.shadow.content("C4", octx, c.trace, texts, detected, res.hits)
            denied = RANK[res.action] >= RANK["strip"]
            focus = next((i for i, d in enumerate(detected) if d["findings"]), 0)
            eid = self._event(
                c, "C4", {"log": "allow", "redact": "redact"}.get(res.policy_action, "deny"),
                "blocked" if denied else "modified" if res.action == "redact" else "passed", res.hits, destination=octx.destination,
                excerpt=masked_excerpt(texts[focus], detected[focus]["findings"]) if res.hits else "", latency_ms=ms(), **common)
            if denied:
                return self.refuse(c, eid, DENY_TEXT)
            slots.write(res.texts)

        if c.server.token_tier == "exchange":
            up = await self._headers(c)
        fwd = copy.deepcopy(c.body)
        fwd["params"]["arguments"] = args
        if isinstance(fwd["params"].get("_meta"), dict):
            fwd["params"]["_meta"] = {k: v for k, v in fwd["params"]["_meta"].items() if not k.startswith("aigs/")}
            if not fwd["params"]["_meta"]:
                del fwd["params"]["_meta"]
        status, msg, back = await self._ask(c, up, fwd)
        if "result" in msg:
            if c.server.untrusted_content or c.server.external:
                await self.rt.taints.mark(c.agent_label, c.ident.user_id, c.server_id)
            if refusal := await self._check_result(c, msg):
                return refusal
        return JSONResponse(msg, status, headers={**c.out_headers, **back})

    async def _confirmation(self, c: "Call", rule, reason: str, args: dict, params: dict) -> Response | None:
        """操作确认。返回 None 表示凭证有效、可以继续执行。"""
        bind = {"user_id": c.ident.user_id, "agent_id": c.agent_label, "server": c.server_id, "tool": c.tool_name, "args_hash": c.args_hash}
        hit = {"rule_id": rule.id, "rule_name": rule.name, "rule_version": rule.version, "mode": "block", "action": "deny", "enforced": True,
               "severity": rule.severity, "count": 1, "categories": ["confirmation"], "labels": [reason]}
        common = {"args_summary": c.args_summary, "content_hash": c.args_hash, "original": c.args_raw}
        if not c.ident.user_id:
            eid = self._event(c, "C2", "confirm", "blocked", [hit], detail="Agent 自主调用，没有可以确认的发起人，按拒绝处理", **common)
            return self.refuse(c, eid, DENY_TEXT)
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        proof = meta.get("aigs/confirmation")
        try:
            if isinstance(proof, dict) and proof.get("id") and proof.get("token"):
                r = await self.rt.control.post(f"/internal/confirmations/{quote(str(proof['id']), safe='')}/redeem", json={**bind, "token": str(proof["token"])})
                if r.status_code == 200:
                    return None
                eid = self._event(c, "C2", "confirm", "blocked", [hit], detail="确认凭证无效、已使用或与本次参数不符", **common)
                return self.refuse(c, eid, DENY_TEXT)
            watched = sorted({x.arg for x in rule.confirm_if}) or sorted(args)
            shown = {k: str(get_arg(args, k))[:200] for k in watched}
            r = await self.rt.control.post("/internal/confirmations", json={
                **bind, "trace_id": c.trace, "rule_id": rule.id, "reason": reason, "user_name": c.ident.user_name, "key_params": shown,
                "app_id": c.agent.app_id if c.agent else ""})
            conf = r.raise_for_status().json()
        except httpx.HTTPError:
            eid = self._event(c, "C2", "confirm", "fail_closed", [hit], detail="确认服务不可用，按拒绝处理", **common)
            return self.refuse(c, eid, UNAVAILABLE_TEXT)
        self._event(c, "C2", "confirm", "pending", [hit], detail=reason, confirmation_id=conf["id"], **common)
        return self.refuse(c, conf["id"], CONFIRM_TEXT, "confirm", {"aigs/confirmation": {"id": conf["id"], "expires_at": conf["expires_at"]}})

    # ---------- C3 ----------

    def _filter(self, c: "Call", result: dict, rules: list) -> list[dict]:
        hits = []
        for r in rules:
            if r.kind != "field_filter" or not scope_matches(r.scope, c.ctx):
                continue
            mode = mode_of(r, c.ctx)
            enforced = mode == "block"
            dropped, hidden = set(), set()

            def one(data, rule=r, d=dropped, h=hidden):
                inner = data["result"] if isinstance(data, dict) and set(data) == {"result"} else data
                v, a, b = filter_fields(inner, rule.allowed_fields, rule.mask_fields)
                d.update(a)
                h.update(b)
                return {"result": v} if inner is not data else v

            if isinstance(result.get("structuredContent"), dict):
                new = one(result["structuredContent"])
                if enforced:
                    result["structuredContent"] = new
            for item in result.get("content") or []:
                box = item if isinstance(item.get("text"), str) else item.get("resource") if isinstance(item.get("resource"), dict) else None
                if not box or not isinstance(box.get("text"), str):
                    continue
                data = try_json(box["text"])
                if data is None:
                    # 配了字段白名单却返回自由文本，无法裁剪；生效时整段移除
                    dropped.add("（非结构化文本）")
                    if enforced:
                        box["text"] = DROPPED_TEXT
                    continue
                new = one(data)
                if enforced:
                    box["text"] = json.dumps(new, ensure_ascii=False)
            if dropped or hidden:
                hits.append({
                    "rule_id": r.id, "rule_name": r.name, "rule_version": r.version, "mode": mode, "action": "redact", "enforced": enforced,
                    "severity": r.severity, "count": len(dropped) + len(hidden), "categories": ["field"],
                    "labels": [f"裁掉 {x}" for x in sorted(dropped)[:5]] + [f"打码 {x}" for x in sorted(hidden)[:5]],
                })
        return hits

    async def _check_result(self, c: "Call", msg: dict, quiet: bool = False) -> Response | None:
        """quiet：初始化、清单类方法只在命中时记录。"""
        t0 = time.perf_counter()
        result = msg["result"]
        if not isinstance(result, dict):
            return None
        if c.tool_name:
            for r in self.rt.shadow.rules("field_filter"):
                if self.rt.shadow.covers(r, c.ctx):
                    # 在裁剪之前判断，并强制只看不改
                    seen = self._filter(c, result, [observing(r)]) if r.enabled else []
                    c.shadow_fields.append((r, [{**h, "enforced": mode_of(r, c.ctx) == "block"} for h in seen]))
        raw = "\n".join(Slots(result, envelope=True).values) if self._keeps_original(c) else ""  # 裁剪之前的
        field_hits = self._filter(c, result, self.rt.policy.rules) if c.tool_name else []
        for r, seen in c.shadow_fields:
            self.rt.shadow.judge(r, c.ctx, c.trace, seen, field_hits)
        slots = Slots(result, envelope=True)
        texts = slots.values
        untrusted = c.server.untrusted_content or c.server.external
        detectors = ["sensitive", "injection", "indirect"] if untrusted or not c.tool_name else ["sensitive"]
        joined = self.rt.audit.content_hash("\n".join(texts))
        strict = (c.tool.on_failure if c.tool else c.server.on_failure) == "closed"
        try:
            data = await self.rt.detection.detect(slots.texts, detectors, keywords_of(self.rt.policy.all_rules, "C3", c.ctx), strict=strict)
            slots.localize(data["items"])
        except DetectionUnavailable as e:
            closed = strict or isinstance(e, DetectionOversize) and blocking(self.rt.policy.rules, "C3", c.ctx)
            eid = self._event(c, "C3", "deny" if closed else "allow", "fail_closed" if closed else "fail_open", field_hits,
                              detection_status="unavailable", detail=str(e), content_hash=joined, original=raw)
            return self.refuse(c, eid, UNAVAILABLE_TEXT) if closed else None
        res = apply_content(self.rt.policy.rules, "C3", c.ctx, texts, data["items"])
        if not quiet:
            self.rt.shadow.content("C3", c.ctx, c.trace, texts, data["items"], res.hits)
        hits = field_hits + res.hits
        if c.partner:  # 返回给外部方等于数据出门，再按对外的出站规则查一遍
            octx = Ctx(**{**c.ctx.__dict__, "destination": "saas"})
            try:
                again = (await self.rt.detection.detect(res.texts, ["sensitive"], keywords_of(self.rt.policy.all_rules, "C4", octx), strict=True))["items"]
            except DetectionUnavailable as e:
                return self.refuse(c, self._event(c, "C4", "deny", "fail_closed", detection_status="unavailable", detail=str(e), content_hash=joined), UNAVAILABLE_TEXT)
            out = apply_content(self.rt.policy.rules, "C4", octx, res.texts, again)
            hits += out.hits
            res.texts = out.texts
            res.action = max(res.action, out.action, key=RANK.__getitem__)
            res.policy_action = max(res.policy_action, out.policy_action, key=RANK.__getitem__)
        if quiet and not hits:
            return None
        denied = RANK[res.action] >= RANK["drop"]
        modified = res.action in ("redact", "strip") or any(h["enforced"] for h in field_hits)
        focus = next((i for i, d in enumerate(data["items"]) if d["findings"]), None)
        policy = res.policy_action if res.policy_action != "log" else "redact" if field_hits else "log"
        eid = self._event(
            c, "C3", {"log": "allow", "redact": "redact", "strip": "strip"}.get(policy, "deny"),
            "blocked" if denied else "modified" if modified else "passed", hits, content_hash=joined, original=raw, detection_status=data["status"],
            excerpt=masked_excerpt(texts[focus], data["items"][focus]["findings"]) if focus is not None and res.hits else "",
            languages=sorted({x for i in data["items"] for x in i["languages"]}), latency_ms=round((time.perf_counter() - t0) * 1000, 1),
            detail="含未检测的图片、音频或二进制内容" if slots.has_binary else "")
        if denied:
            return self.refuse(c, eid, DENY_TEXT)
        slots.write(res.texts)
        return None


def _noted(hit: dict) -> list[dict]:
    """附在授权记录里的命中。告警模式的要另外标出来，那条记录本身是放行。"""
    return [{**hit, **({"alert": True} if hit["mode"] == "alert" else {})}] if hit else []


def _summarize(args: dict, detected: list | None) -> str:
    """参数摘要：敏感内容打码；检测不可用时只记字段名和类型，不冒险写原文。"""
    if detected is None:
        return json.dumps({k: f"<{type(v).__name__}>" for k, v in args.items()}, ensure_ascii=False)
    shadow = copy.deepcopy(args)
    slots = Slots(shadow)
    slots.write([masked_excerpt(v, item["findings"], 80) for v, item in zip(slots.values, detected, strict=True)])
    return json.dumps(shadow, ensure_ascii=False)[:600]


class Call:
    """一次请求的上下文。"""

    def __init__(self, gw: MCPGateway, server_id: str, request: Request, body: dict, ident: Identity):
        self.gw, self.request, self.body, self.ident = gw, request, body, ident
        policy = gw.rt.policy
        self.trace = trace_id_from(request.headers)
        self.out_headers = {"x-aigs-trace-id": self.trace}
        self.modern = (request.headers.get("mcp-protocol-version") or "") >= MODERN
        self.server_id = server_id[:64]
        self.server: Server | None = policy.servers.get(server_id)
        self.agent: Agent | None = policy.agents_by_client.get(ident.agent_client_id) if ident.agent_client_id else None
        self.partner = policy.partners.get(self.agent.partner_id) if self.agent and self.agent.partner_id else None
        self.agent_label = self.agent.id if self.agent else ident.agent_client_id
        # 身份存在但没登记过的 Agent 同样按影子 Agent 处置
        self.shadow = ident.path == "shadow" or bool(ident.agent_client_id and not self.agent)
        if self.shadow and ident.agent_client_id:
            ident.basis += f"；Agent {ident.agent_client_id} 未登记"
        self.tool: Tool | None = None
        self.tool_name = ""
        self.args_summary = ""
        self.builtin_hits: dict[str, str] = {}
        self.builtin_enforced: set[str] = set()
        self.shadow_fields: list = []
        self.args_hash = ""
        self.args_raw = ""  # 只有这个应用开启了保存原文才有
        self.source = request.client.host if request.client else ""
        # 这次要取用的凭据引用：Agent 有自己的就用自己的。换子令牌的服务不用长期凭据
        self.credential_ref = "" if not self.server or self.server.token_tier == "exchange" else (
            self.agent.credentials.get(server_id) if self.agent else None) or self.server.credential_ref
        # 本次用到的凭据明文，只用来从返回内容里抹掉
        self.hide: list[str] = []
        self.ctx = Ctx(
            app=self.agent.app_id if self.agent else "", agent=self.agent.id if self.agent else "", server=self.server_id,
            user_roles=ident.user_roles, claims=ident.user_claims, path=ident.path, user=ident.user_id, posture=policy.posture,
        )

    def set_tool(self, name: str):
        self.tool_name = self.ctx.tool = name[:128]
        self.tool = next((t for t in self.server.tools if t.name == name), None) if self.server else None


def create_app(rt: Runtime | None = None, upstream_transport=None) -> GatewayTenants:
    return GatewayTenants("mcp-gateway", rt or Runtime("mcp-gateway"), lambda r: tenant_app(r, upstream_transport))


def tenant_app(rt: Runtime, upstream_transport=None) -> FastAPI:
    gw = MCPGateway(rt, upstream_transport)
    origins = {x.strip() for x in rt.settings.allowed_origins.split(",") if x.strip()}

    @asynccontextmanager
    async def lifespan(_):
        await rt.start()
        yield
        await rt.stop()
        await gw.http.aclose()

    app = FastAPI(title="AIGS MCP 网关", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(BodyLimit)
    app.state.gw = gw

    @app.get("/healthz")
    def healthz():
        return rt.health()

    @app.get("/readyz")
    def readyz():
        return JSONResponse(*rt.ready())

    @app.get("/sts/jwks")
    def jwks():
        """后端用这里的公钥校验子令牌。"""
        return JSONResponse(rt.jwks(), headers={"cache-control": "public, max-age=60"})

    @app.post("/mcp/{server_id}")
    async def mcp(server_id: str, request: Request):
        origin = request.headers.get("origin")
        if origin and origin not in origins:
            return rpc_error(None, -32600, "来源不在允许清单里", 403)
        return await gw.handle(server_id, request)

    @app.api_route("/mcp/{server_id}", methods=["GET", "DELETE"])
    async def other(server_id: str, request: Request):
        # GET 的服务端推送流不经检查点，不开放；规范允许返回 405。DELETE 让上游会话自然过期
        return Response(status_code=405, headers={"allow": "POST"})

    return app
