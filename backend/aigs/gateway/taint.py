"""污点跟踪：一个 Agent 替一个人读过外部内容之后，一段时间内的外发和高风险操作要多一道确认。

外部内容里有没有藏指令，检测不一定认得出来；但“读了外部内容，接着往外发”是认得出来的。
网关有好几个实例，标记存在控制面。本实例标的立刻生效，不等控制面。
"""
import logging
import time

import httpx

from ..common import sha256

log = logging.getLogger("aigs.gateway")
RULE = "c2.tainted-outbound"
AGAIN = 30  # 同一对 Agent 和员工，多久向控制面续一次


class Taints:
    def __init__(self, rt):
        self.rt, self.seconds = rt, rt.settings.taint_minutes * 60
        self.here: dict[str, tuple[float, str]] = {}
        self.told: dict[str, float] = {}

    @staticmethod
    def key(agent: str, user: str) -> str:
        return sha256(f"{agent}|{user}")[:32] if agent or user else ""

    @property
    def on(self) -> bool:
        rule = self.rt.policy.builtin.get(RULE)
        return bool(rule and rule.enabled) or any(r.id == RULE and r.enabled for r in self.rt.policy.shadow)

    async def mark(self, agent: str, user: str, server: str):
        """读完、把内容交给 Agent 之前调用，它拿到内容时标记已经在了。"""
        key, now = self.key(agent, user), time.monotonic()
        if not key or not self.on:
            return
        if len(self.here) > 20_000:
            self.here = {k: v for k, v in self.here.items() if v[0] > now}
            self.told = {k: v for k, v in self.told.items() if k in self.here}
        self.here[key] = (now + self.seconds, server)
        if now - self.told.get(key, float("-inf")) < AGAIN:
            return
        try:
            (await self.rt.control.post("/internal/taints", json={"id": key, "seconds": self.seconds, "server": server})).raise_for_status()
            self.told[key] = now
        except httpx.HTTPError as e:
            log.warning("污点标记没有同步到控制面：%s", type(e).__name__)

    async def source(self, agent: str, user: str) -> str | None:
        """从哪个服务读过外部内容。空串表示没读过；None 表示问不到，别的实例可能标过。"""
        key = self.key(agent, user)
        if not key:
            return ""
        until, server = self.here.get(key, (0.0, ""))
        if until > time.monotonic():
            return server
        try:
            r = await self.rt.control.get(f"/internal/taints/{key}")
            return str(r.raise_for_status().json().get("server") or "")
        except (httpx.HTTPError, ValueError):
            return None
