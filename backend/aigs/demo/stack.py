"""在一个进程里启动整套服务：演示、测试共用。正式部署时各服务独立运行，见 deploy/。"""
import logging
import os
import secrets
import socket
import threading
import time
from dataclasses import replace
from pathlib import Path

import httpx
import uvicorn

from ..control.app import create_app as control_app
from ..detection.service import create_app as detection_app
from ..gateway.ai import create_app as ai_app
from ..gateway.mcp import create_app as mcp_app
from ..gateway.runtime import Runtime
from ..settings import Settings
from .idp import ISSUER, DemoIdp
from .im import DemoIm, DemoMail
from .upstreams import DemoState, DemoVault, RequireKey, RequireToken, llm_app, mcp_servers

logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpx2").setLevel(logging.WARNING)

NAMES = ["control", "ai", "mcp", "detection", "idp", "llm", "vault", "im"]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Service:
    def __init__(self, app, port: int, host: str = "127.0.0.1"):
        self.app, self.port, self.host = app, port, host
        self.start()

    def start(self):
        self.server = uvicorn.Server(uvicorn.Config(self.app, host=self.host, port=self.port, log_level="warning", access_log=False))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.time() + 30
        while not self.server.started:
            if time.time() > deadline or not self.thread.is_alive():
                raise RuntimeError(f"端口 {self.port} 上的服务没有启动")
            time.sleep(0.02)

    def stop(self):
        self.server.should_exit = True
        self.thread.join(10)


class Stack:
    def __init__(self, data_dir: str, ports: dict[str, int] | None = None, console_dir: str = "", poll: float = 0.2, **overrides):
        self.ports = ports or {n: free_port() for n in NAMES}
        for name in ("vault", "im", "smtp"):
            self.ports.setdefault(name, free_port())
        self.state, self.idp = DemoState(), DemoIdp()
        # 演示用保险箱。网关的登录凭据走环境变量，业务凭据只在保险箱里
        for name in ("AIGS_VAULT_ROLE_ID", "AIGS_VAULT_SECRET_ID"):
            os.environ.setdefault(name, secrets.token_urlsafe(16))
        self.vault = DemoVault(os.environ["AIGS_VAULT_ROLE_ID"], os.environ["AIGS_VAULT_SECRET_ID"])
        self.vault.put("aigs/mail-service", api_key="demo-mail-" + secrets.token_hex(8))
        self.vault.put("aigs/original-key", key=secrets.token_urlsafe(32))
        self.vault.put("aigs/im-demo", secret=secrets.token_urlsafe(24))
        url = lambda n: f"http://127.0.0.1:{self.ports[n]}"  # noqa: E731
        os.environ.setdefault("AIGS_SERVICE_TOKEN", secrets.token_urlsafe(32))
        os.environ.setdefault("AIGS_HASH_KEY", secrets.token_urlsafe(32))
        self.settings = replace(
            Settings(), control_url=url("control"), detection_url=url("detection"), data_dir=data_dir, idp_issuers=ISSUER, idp_jwks_urls=url("idp") + "/jwks", oidc_client_id="aigs-console", oidc_discovery_url=url("idp") + "/.well-known/openid-configuration",
            policy_poll_seconds=poll, demo_idp_url=url("idp"), console_dir=console_dir, location="演示环境", console_url=url("control"), original_key_ref="vault:corp-vault/original-key#key",
            smtp_host="127.0.0.1", smtp_port=self.ports["smtp"], smtp_security="none", smtp_from="aigs@hengyuan.example", **{"scim_token": secrets.token_urlsafe(24), **overrides})
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        self.services: dict[str, Service] = {}
        self._add("idp", self.idp.app())
        self._add("llm", llm_app(self.state))
        self._add("vault", self.vault.app())
        self.im = DemoIm(lambda: self.vault.data["aigs/im-demo"][-1]["fields"]["secret"], lambda: url("control") + "/im/demo-im/callback")
        self.mail = DemoMail(self.ports["smtp"], self.im.mails)
        self._add("im", self.im.app())
        self.mcp = mcp_servers(self.state)
        self.mcp_ports = {n: free_port() for n in self.mcp}
        for name, srv in self.mcp.items():
            app = srv.streamable_http_app()
            if name == "erp-mcp":
                app = RequireToken(app, self.mcp_upstream(name), self._jwks, self.settings.sts_issuer, self.state)
            elif name == "mail-mcp":
                app = RequireKey(app, lambda: self.vault.data["aigs/mail-service"][-1]["fields"]["api_key"], self.state)
            self.services[name] = Service(app, self.mcp_ports[name])
        self._add("detection", detection_app(self.settings))
        self._add("control", control_app(self.settings))
        self._add("ai", ai_app(Runtime("ai-gateway", self.settings)))
        self._add("mcp", mcp_app(Runtime("mcp-gateway", self.settings)))

    def _add(self, name: str, app):
        self.services[name] = Service(app, self.ports[name])

    async def _jwks(self) -> dict:
        async with httpx.AsyncClient(timeout=3, trust_env=False) as h:
            return (await h.get(self.url("mcp") + "/sts/jwks")).json()

    def url(self, name: str) -> str:
        return f"http://127.0.0.1:{self.ports[name]}"

    def mcp_upstream(self, name: str) -> str:
        return f"http://127.0.0.1:{self.mcp_ports[name]}/mcp"

    def stop(self):
        for s in reversed(list(self.services.values())):
            s.stop()

    def api(self, user: str, tenant: str = "") -> httpx.Client:
        return httpx.Client(base_url=self.url("control") + (f"/t/{tenant}" if tenant else ""), headers={"Authorization": f"Bearer {self.idp.user(user)}"}, timeout=20, event_hooks={"response": [_raise]})

    def sync(self, timeout: float = 15):
        """等两个网关都拿到最新策略。"""
        want = httpx.get(self.url("control") + "/internal/bundle", headers={"X-AIGS-Service": self.settings.service_token}).json()["revision"]
        deadline = time.time() + timeout
        while time.time() < deadline:
            if all(httpx.get(self.url(n) + "/healthz").json()["policy_revision"] >= want for n in ("ai", "mcp")):
                return
            time.sleep(0.05)
        raise RuntimeError("网关没有在规定时间内同步到最新策略")


def _raise(r: httpx.Response):
    if r.status_code >= 400:
        r.read()
        raise RuntimeError(f"{r.request.method} {r.request.url.path} -> {r.status_code} {r.text}")
