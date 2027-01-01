"""租户（设计 §3、架构 §17）：每个子公司一个租户，各有一套完整的控制面和网关实例，只共用进程和域名。

集团自己是主租户 main，地址不带前缀；其他租户的地址都是 /t/<编号>/…，控制台、网关、回调、SCIM 都一样。
数据在各自的库或模式里，密钥由主密钥按租户推算，凭据的环境变量名带租户前缀，所以一个租户里的任何配置都够不到另一个租户。
"""
import asyncio
import json
import logging
import re
from typing import Literal

from pydantic import BaseModel, Field

log = logging.getLogger("aigs.tenancy")
MAIN = "main"
# 不允许连续或结尾的连字符：环境变量名用两个下划线隔开租户编号，east--x 会和 east 混在一起
ID = r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$"
_PATH = re.compile(r"^/t/([^/]+)(/.*)?$", re.S)


class Tenant(BaseModel):
    id: str = Field(pattern=ID, min_length=2, max_length=23)
    name: str = Field(min_length=1, max_length=80)
    status: Literal["active", "suspended"] = "active"
    # 这个租户自己的身份系统。不填就用集团的，靠令牌里的租户字段区分
    issuers: list[str] = Field([], max_length=5)
    # 已经划给别的租户的签发方，主租户用来排除
    foreign: list[str] = []


def env_name(tenant: str) -> str:
    return tenant.upper().replace("-", "_")


def env_prefix(kind: str, tenant: str) -> str:
    """租户自己的变量名前缀，例如 T_EAST__。后面是两个下划线，east 才够不到 east-west 的 T_EAST_WEST__。"""
    return f"{kind}_{env_name(tenant)}__"


class Dispatcher:
    """按地址前缀把请求交给对应租户的应用，并管理它们的启动和停止。"""

    interval = 5.0

    def __init__(self, main):
        self.apps = {MAIN: main}
        self.running: dict[str, object] = {}
        self.blocked: set[str] = set()
        self.lock = asyncio.Lock()

    @property
    def state(self):
        return self.apps[MAIN].state

    async def listed(self) -> list[Tenant]:
        return []

    def make(self, t: Tenant):
        raise NotImplementedError

    async def refresh(self):
        async with self.lock:
            for t in await self.listed():
                self.blocked = self.blocked | {t.id} if t.status == "suspended" else self.blocked - {t.id}
                if t.id in self.apps:
                    continue
                try:
                    app = await asyncio.to_thread(self.make, t)
                    await self._start(t.id, app)
                except Exception as e:
                    log.warning("租户 %s 还不能启动：%s", t.id, e)
                    continue
                self.apps[t.id] = app

    async def _start(self, tid: str, app):
        ctx = app.router.lifespan_context(app)
        await ctx.__aenter__()
        self.running[tid] = ctx

    async def _watch(self):
        while True:
            await asyncio.sleep(self.interval)
            try:
                await self.refresh()
            except Exception:
                log.exception("更新租户清单出错")

    async def _lifespan(self, receive, send):
        await receive()
        task = None
        try:
            await self._start(MAIN, self.apps[MAIN])
            await self.refresh()
            task = asyncio.create_task(self._watch())
        except Exception as e:
            log.exception("启动失败")
            await send({"type": "lifespan.startup.failed", "message": str(e)})
            return
        await send({"type": "lifespan.startup.complete"})
        await receive()
        task.cancel()
        for ctx in reversed(list(self.running.values())):
            try:
                await ctx.__aexit__(None, None, None)
            except Exception:
                log.exception("停止时出错")
        self.running = {}
        # 停了再启动时，其他租户重新创建
        self.apps = {MAIN: self.apps[MAIN]}
        await send({"type": "lifespan.shutdown.complete"})

    async def find(self, tid: str):
        if tid == MAIN:
            return None  # 主租户只有不带前缀这一个地址
        if tid not in self.apps and len(tid) <= 23 and re.fullmatch(ID, tid):
            await self.refresh()
        return self.apps.get(tid)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self._lifespan(receive, send)
        m = _PATH.match(scope.get("path", ""))
        if not m:
            return await self.apps[MAIN](scope, receive, send)
        tid, rest = m.group(1), m.group(2)
        app = await self.find(tid)
        if not app or scope["type"] != "http":
            return await self.reply(send, 404, "没有这个租户")
        if why := self.refuse(tid):
            return await self.reply(send, 403, why)
        if not rest:
            return await self.reply(send, 307, "", [(b"location", f"/t/{tid}/".encode())])
        await app({**scope, "path": rest, "raw_path": rest.encode()}, receive, send)

    def refuse(self, tid: str) -> str:
        return ""

    @staticmethod
    async def reply(send, status: int, detail: str, headers=()):
        body = json.dumps({"detail": detail}, ensure_ascii=False).encode()
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json; charset=utf-8"), *headers]})
        await send({"type": "http.response.body", "body": body})
