"""凭据引用的解析。网关和控制面都不保存凭据：配置里只有引用，用的时候去客户的凭据产品里取（FR-54）。

引用有两种写法：
  env:变量名                      简单部署用，值在主机的环境变量里，轮换后要重启
  vault:连接器/路径#字段           从凭据产品实时取，默认不缓存，用完即丢

取回的值只在内存里使用，不写日志、不落盘、不进异常信息。
"""
import asyncio
import base64
import os
import re
import time
from dataclasses import dataclass
from urllib.parse import quote

import httpx

from .policy.models import Connector
from .tenancy import env_prefix

_VAULT = re.compile(r"^vault:([a-z0-9][a-z0-9_\-]{0,31})/([^#\s]{1,300})#([A-Za-z0-9_.\-]{1,64})$")
_ENV = re.compile(r"^env:([A-Za-z_][A-Za-z0-9_]{0,127})$")


class CredentialError(ValueError):
    """取不到凭据。信息里只有引用，没有值。"""


@dataclass
class Fetched:
    value: str
    # 凭据产品里的版本号和这一版的写入时间，用来判断有没有轮换过；环境变量没有这两项
    version: int | None = None
    created: str = ""


def parse_ref(ref: str) -> tuple[str, ...]:
    """返回 ("env", 变量名) 或 ("vault", 连接器, 路径, 字段)。格式不对就抛错，防止有人把密钥直接填进来。"""
    if m := _ENV.match(ref):
        # 平台自己的密钥也在环境变量里，不能被当成后端凭据发出去
        if m.group(1).upper().startswith("AIGS_"):
            raise CredentialError("AIGS_ 开头的环境变量是平台自己的配置，不能当凭据用")
        return "env", m.group(1)
    if m := _VAULT.match(ref):
        if any(p in ("", ".", "..") for p in m.group(2).split("/")):
            raise CredentialError("凭据路径不正确")
        return "vault", m.group(1), m.group(2), m.group(3)
    raise CredentialError("凭据只能写引用（env:变量名，或 vault:连接器/路径#字段），不能直接填密钥")


def check_env(name: str, tenant: str):
    """环境变量是整个部署共用的。名字里带上租户，一个租户才引用不到另一个租户的密钥。"""
    mine = env_prefix("T", tenant)
    if tenant != "main" and not name.startswith(mine):
        raise CredentialError(f"这个租户只能用 {mine} 开头的环境变量")
    if tenant == "main" and name.startswith("T_"):
        raise CredentialError("T_ 开头的环境变量是留给各个租户的")


def _from_env(name: str, ref: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise CredentialError(f"凭据引用 {ref} 没有取到值")
    return value


def auth_headers(server, cred: str) -> dict[str, str]:
    """按服务登记的方式把凭据放进请求头。"""
    if not cred:
        return {}
    if server.credential_style == "header":
        return {server.credential_header.lower(): cred}
    if server.credential_style == "basic":
        return {"authorization": "Basic " + base64.b64encode(cred.encode()).decode()}
    return {"authorization": f"Bearer {cred}"}


class VaultClient:
    """HashiCorp Vault 和 OpenBao 的 KV v2 接口。"""

    def __init__(self, conn: Connector, transport=None):
        self.conn = conn
        # trust_env=False：凭据请求不走系统代理
        self.http = httpx.AsyncClient(base_url=conn.address.rstrip("/"), timeout=conn.timeout_ms / 1000, transport=transport, trust_env=False)
        self.token, self.until = "", 0.0
        self.lock = asyncio.Lock()

    async def _login(self) -> str:
        # 登录令牌过期的一刻会有很多请求同时进来，只让一个去登录
        async with self.lock:
            return await self._login_once()

    async def _login_once(self) -> str:
        c = self.conn
        if c.auth == "token":
            return _from_env(c.token_env, f"env:{c.token_env}")
        if self.token and time.monotonic() < self.until:
            return self.token
        body = {"role_id": _from_env(c.role_id_env, f"env:{c.role_id_env}"), "secret_id": _from_env(c.secret_id_env, f"env:{c.secret_id_env}")}
        r = await self.http.post("/v1/auth/approle/login", json=body, headers=self._ns())
        if r.status_code != 200:
            raise CredentialError(f"登录凭据产品“{c.id}”失败（HTTP {r.status_code}），请检查 AppRole 配置")
        auth = r.json()["auth"]
        self.token = auth["client_token"]
        # 提前一点换新的登录令牌，避免刚好在调用途中过期
        self.until = time.monotonic() + max(int(auth.get("lease_duration") or 0) * 0.8, 1)
        return self.token

    def _ns(self) -> dict:
        return {"x-vault-namespace": self.conn.namespace} if self.conn.namespace else {}

    async def _get(self, kind: str, path: str) -> httpx.Response:
        full = "/".join(quote(p, safe="") for p in f"{self.conn.prefix}/{path}".strip("/").split("/"))
        url = f"/v1/{quote(self.conn.mount, safe='/')}/{kind}/{full}"
        for attempt in (0, 1):
            r = await self.http.get(url, headers={"x-vault-token": await self._login(), **self._ns()})
            if r.status_code == 403 and attempt == 0 and self.conn.auth == "approle":
                self.token = ""  # 登录令牌可能被提前吊销，重新登录一次
                continue
            return r
        return r

    async def read(self, path: str, field: str, ref: str) -> Fetched:
        try:
            r = await self._get("data", path)
            if r.status_code != 200:
                why = {403: "没有读取权限", 404: "路径不存在或已删除"}.get(r.status_code, f"HTTP {r.status_code}")
                raise CredentialError(f"凭据引用 {ref} 取不到值：{why}")
            data = r.json()["data"]
            value = (data.get("data") or {}).get(field)
            if not isinstance(value, str) or not value:
                raise CredentialError(f"凭据引用 {ref} 取不到值：没有字段 {field}")
            meta = data.get("metadata") or {}
            return Fetched(value, meta.get("version"), str(meta.get("created_time") or ""))
        except (httpx.HTTPError, KeyError, TypeError, AttributeError) as e:
            raise CredentialError(f"连不上凭据产品“{self.conn.id}”，凭据引用 {ref} 取不到值") from e

    async def gone(self, path: str) -> bool | None:
        """这条凭据在产品里是不是已经删除。None 表示查不出来。"""
        try:
            r = await self._get("data", path)
        except (httpx.HTTPError, CredentialError):
            return None
        return True if r.status_code == 404 else False if r.status_code == 200 else None

    async def check(self) -> str:
        """测试连接：能登录，且登录令牌有效。返回空串表示正常。"""
        try:
            r = await self.http.get("/v1/auth/token/lookup-self", headers={"x-vault-token": await self._login(), **self._ns()})
            return "" if r.status_code == 200 else f"登录令牌无效（HTTP {r.status_code}）"
        except CredentialError as e:
            return str(e)
        except (httpx.HTTPError, KeyError, ValueError):
            return "连不上这个地址，或对方不是 Vault / OpenBao"


class Credentials:
    """按引用取凭据。停用的引用一律不给。"""

    def __init__(self, transport=None, tenant: str = "main"):
        self.transport, self.tenant = transport, tenant
        self.clients: dict[str, VaultClient] = {}
        self.blocked: set[str] = set()
        self.cache: dict[str, tuple[float, Fetched]] = {}

    def load(self, connectors: list[Connector], blocked=()):
        self.blocked = set(blocked)
        keep = {c.id: c for c in connectors}
        # 配置没变的连接器沿用已有连接和登录令牌
        self.clients = {k: self.clients[k] if k in self.clients and self.clients[k].conn == c else VaultClient(c, self.transport) for k, c in keep.items()}
        self.cache = {}

    async def fetch(self, ref: str) -> Fetched:
        if ref in self.blocked:
            raise CredentialError(f"凭据引用 {ref} 已停用")
        kind, *rest = parse_ref(ref)
        if kind == "env":
            check_env(rest[0], self.tenant)
            return Fetched(_from_env(rest[0], ref))
        conn, path, field = rest
        client = self.clients.get(conn)
        if not client:
            raise CredentialError(f"凭据引用 {ref} 里的连接器没有登记")
        ttl = client.conn.cache_seconds
        if ttl and (hit := self.cache.get(ref)) and time.monotonic() - hit[0] < ttl:
            return hit[1]
        out = await client.read(path, field, ref)
        if ttl:
            self.cache[ref] = (time.monotonic(), out)
        return out

    async def get(self, ref: str) -> str:
        return (await self.fetch(ref)).value if ref else ""

    async def gone(self, ref: str) -> bool | None:
        kind, *rest = parse_ref(ref)
        if kind == "env":
            return None  # 环境变量在各台主机上，控制面看不到
        client = self.clients.get(rest[0])
        return await client.gone(rest[1]) if client else None

    async def aclose(self):
        for c in self.clients.values():
            await c.http.aclose()
        self.clients = {}
