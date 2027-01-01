"""演示用客户端：用官方 MCP SDK 连网关，证明标准 Agent 改地址就能接入。"""
from contextlib import asynccontextmanager

import httpx
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from .stack import Stack


@asynccontextmanager
async def agent(st: Stack, server: str, user: str = "", client: str = "", mode: str = "auto", trace: str = ""):
    """user 为空是 Agent 自主调用；client 也为空是影子 Agent。"""
    headers = {}
    if user:
        headers["Authorization"] = f"Bearer {st.idp.user(user)}"
        if client:
            headers["X-AIGS-Agent-Token"] = st.idp.agent(client)
    elif client:
        headers["Authorization"] = f"Bearer {st.idp.agent(client)}"
    if trace:
        headers["traceparent"] = f"00-{trace}-00f067aa0ba902b7-01"
    async with httpx2.AsyncClient(headers=headers, timeout=30) as h:
        async with Client(streamable_http_client(f"{st.url('mcp')}/mcp/{server}", http_client=h), mode=mode, cache=None) as c:
            yield c


def text(result) -> str:
    return "\n".join(getattr(x, "text", "") for x in result.content)


def chat(st: Stack, key: str, content: str, user: str = "", trace: str = "", **kw) -> httpx.Response:
    headers = {"Authorization": f"Bearer {key}"}
    if user:
        headers["X-AIGS-User-Token"] = st.idp.user(user)
    if trace:
        headers["traceparent"] = f"00-{trace}-00f067aa0ba902b7-01"
    messages = content if isinstance(content, list) else [{"role": "user", "content": content}]
    return httpx.post(st.url("ai") + "/v1/chat/completions", json={"model": "demo-model", "messages": messages, **kw}, headers=headers, timeout=30)
