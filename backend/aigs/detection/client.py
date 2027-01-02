"""网关侧的检测客户端：超时加熔断。检测引擎全挂时网关仍能按故障策略工作（架构 §19）。"""
import asyncio
import re
import time

import httpx

from .. import metrics
from .normalize import normalize, to_original

MAX_ITEMS = 20_000
_LONE = re.compile(r"[\ud800-\udfff]")


class DetectionUnavailable(Exception):
    pass


class DetectionOversize(DetectionUnavailable):
    """内容太长，没有检查。长度由调用方决定，不算引擎故障：有规则在阻断时要拒绝，否则加长内容就能绕过检测。"""


class DetectionClient:
    def __init__(self, url: str, token: str, timeout_ms: int, failures: int, open_seconds: float, transport=None):
        self.http = httpx.AsyncClient(
            base_url=url, headers={"X-AIGS-Service": token}, timeout=timeout_ms / 1000, transport=transport
        )
        self.timeout = timeout_ms / 1000
        self.max_failures, self.open_seconds = failures, open_seconds
        self.failures = 0
        self.open_until = 0.0
        # 客户自己的识别项。在网关本地查：条目可能有几百个，不能每次请求都带给检测引擎
        self.items: list = []
        # 最长的识别项有多长。流式输出至少要扣住这么多字，否则会先放出前半截
        self.reach = 0
        # 有规则要看外部链接时才查
        self.links = False
        # 客户关掉的语言：不送检测模型，只跑规则
        self.no_models: list[str] = []

    def _own(self, texts: list[str], data: dict):
        from ..policy.dlp import find
        for text, out in zip(texts, data["items"], strict=True):
            norm, index = normalize(text)
            for item in self.items if norm else ():
                for a, b in find(item, norm):
                    a, b = to_original(index, a, b)
                    out["findings"].append({"category": f"dlp.{item.id}", "label": item.name, "start": a, "end": b, "score": 1.0, "tier": "客户识别库"})

    @property
    def state(self) -> str:
        return "open" if time.monotonic() < self.open_until else "closed"

    async def detect(self, texts: list[str], detectors: list[str], keywords: list[str] = (), strict: bool = False, prompt: str = "", external: list[bool] | None = None) -> dict:
        """external：每段文字是不是外部来的。strict：故障时要拒绝的对象用。检测模型没跑成、只跑了规则层，也算没有检测。"""
        if not any(texts):
            return {"items": [{"id": str(i), "findings": [], "languages": []} for i in range(len(texts))], "status": "ok"}
        if self.state == "open":
            metrics.DETECT_FAILED.labels("breaker").inc()
            raise DetectionUnavailable("熔断中")
        if len(texts) > MAX_ITEMS:
            raise DetectionOversize("内容条数超过检测上限")
        # 半个代理字符编不进 UTF-8，不换掉的话请求发不出去，会被当成引擎故障，连续几次还会触发熔断
        texts = [_LONE.sub("\ufffd", t) for t in texts]
        began = time.perf_counter()
        try:
            resp = await self.http.post("/v1/detect", json={
                "items": [{"id": str(i), "text": t, **({"external": external[i]} if external else {})} for i, t in enumerate(texts)],
                "detectors": detectors, "keywords": list(keywords), **({"no_models": self.no_models} if self.no_models else {}), **({"prompt": _LONE.sub("\ufffd", prompt[-20_000:])} if prompt else {}),
            }, timeout=self.timeout + sum(map(len, texts)) / 100_000)  # 长内容按长度放宽，不能因为长就超时放行
            if resp.status_code in (413, 422):
                raise DetectionOversize("内容超出检测引擎能接受的范围")
            data = resp.raise_for_status().json()
        except (httpx.HTTPError, ValueError) as e:
            self.failures += 1
            if self.failures >= self.max_failures:
                # 到期后放一个请求过去试探；再失败会立刻重新熔断，因为计数没有清零
                self.open_until = time.monotonic() + self.open_seconds
            metrics.DETECT_FAILED.labels("timeout" if isinstance(e, httpx.TimeoutException) else "error").inc()
            raise DetectionUnavailable("检测超时" if isinstance(e, httpx.TimeoutException) else "检测引擎不可用") from e
        finally:
            metrics.DETECT_SECONDS.observe(time.perf_counter() - began)
        self.failures = 0
        if data["status"] == "too_large":
            raise DetectionOversize("内容超过检测上限")
        if self.items and "sensitive" in detectors:
            try:
                await asyncio.to_thread(self._own, texts, data) if sum(map(len, texts)) > 20_000 else self._own(texts, data)
            except TimeoutError:
                data["status"] = "partial"
        if self.links and "sensitive" in detectors:
            from ..policy.links import find
            found = await asyncio.to_thread(lambda: [find(t) for t in texts]) if sum(map(len, texts)) > 20_000 else [find(t) for t in texts]
            for out, more in zip(data["items"], found, strict=True):
                out["findings"] += more
        if strict and data["status"] == "partial":
            metrics.DETECT_FAILED.labels("partial").inc()
            raise DetectionUnavailable("检测模型不可用，只完成了规则检测")
        return data
