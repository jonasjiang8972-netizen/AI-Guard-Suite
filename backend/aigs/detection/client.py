"""网关侧的检测客户端：超时加熔断。检测引擎全挂时网关仍能按故障策略工作（架构 §19）。"""
import time

import httpx


class DetectionUnavailable(Exception):
    pass


class DetectionClient:
    def __init__(self, url: str, token: str, timeout_ms: int, failures: int, open_seconds: float, transport=None):
        self.http = httpx.AsyncClient(
            base_url=url, headers={"X-AIGS-Service": token}, timeout=timeout_ms / 1000, transport=transport
        )
        self.max_failures, self.open_seconds = failures, open_seconds
        self.failures = 0
        self.open_until = 0.0

    @property
    def state(self) -> str:
        return "open" if time.monotonic() < self.open_until else "closed"

    async def detect(self, texts: list[str], detectors: list[str], keywords: list[str] = ()) -> dict:
        if not any(texts):
            return {"items": [{"id": str(i), "findings": [], "languages": []} for i in range(len(texts))], "status": "ok"}
        if self.state == "open":
            raise DetectionUnavailable("熔断中")
        try:
            resp = await self.http.post("/v1/detect", json={
                "items": [{"id": str(i), "text": t} for i, t in enumerate(texts)],
                "detectors": detectors, "keywords": list(keywords),
            })
            data = resp.raise_for_status().json()
        except (httpx.HTTPError, ValueError) as e:
            self.failures += 1
            if self.failures >= self.max_failures:
                # 到期后放一个请求过去试探；再失败会立刻重新熔断，因为计数没有清零
                self.open_until = time.monotonic() + self.open_seconds
            raise DetectionUnavailable("检测超时" if isinstance(e, httpx.TimeoutException) else "检测引擎不可用") from e
        self.failures = 0
        if data["status"] == "too_large":
            raise DetectionUnavailable("内容超过检测上限")
        return data
