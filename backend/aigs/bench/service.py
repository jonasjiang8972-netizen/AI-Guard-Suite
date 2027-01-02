"""独立的沙箱服务：放在单独的容器里，没有外网，也没有平台的任何密钥（架构 §18）。

控制面把规则、样本和模拟数据发过来，这里跑完把结果送回去。每次测试仍然在一次性的子进程里执行，见 sandbox.py。
"""
import hmac
import os
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from ..common import BodyLimit
from .sandbox import TIMEOUT, Pool, SandboxError

LIMIT = 64 * 2**20


def create_app(token: str = "") -> FastAPI:
    token = token or os.environ.get("AIGS_SANDBOX_TOKEN", "")
    if not token:
        raise RuntimeError("缺少环境变量 AIGS_SANDBOX_TOKEN")
    pool = Pool()

    @asynccontextmanager
    async def lifespan(_):
        yield
        pool.stop()

    app = FastAPI(title="AIGS 沙箱", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(BodyLimit, limit=LIMIT)

    def service(x_aigs_service: str = Header("")):
        if not hmac.compare_digest(x_aigs_service.encode(), token.encode()):
            raise HTTPException(401, "服务令牌不正确")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz():
        return {"status": "ready"}

    @app.post("/run", dependencies=[Depends(service)])
    async def run(request: Request):
        try:
            return await run_in_threadpool(pool.run, await request.json())
        except SandboxError as e:
            return JSONResponse({"detail": str(e)}, 422)

    return app


class RemotePool:
    """控制面这一侧，用法和 Pool 一样。"""

    def __init__(self, url: str, token: str):
        self.http = httpx.Client(base_url=url, headers={"X-AIGS-Service": token}, timeout=TIMEOUT + 15, trust_env=False)

    def run(self, job: dict) -> dict:
        try:
            r = self.http.post("/run", json=job)
            out = r.json()
        except (httpx.HTTPError, ValueError) as e:
            raise SandboxError("连不上沙箱服务，请检查它是否在运行") from e
        if r.status_code != 200:
            raise SandboxError(str(out.get("detail") or f"沙箱服务返回 {r.status_code}"))
        return {**out, "isolation": f"独立容器；{out['isolation']}"}

    def stop(self):
        self.http.close()
