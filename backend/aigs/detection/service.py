import hmac
import os

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .. import metrics
from ..settings import Settings
from . import guard
from .client import MAX_ITEMS
from .engine import Engine


class Item(BaseModel):
    id: str
    text: str
    # 这段文字来自文档、网页或工具返回，不是员工自己写的。不写时按检测项判断
    external: bool | None = None


class DetectRequest(BaseModel):
    items: list[Item] = Field(max_length=MAX_ITEMS)
    detectors: list[str] = ["sensitive", "injection"]
    keywords: list[str] = []
    # 含这些语言的文字不送检测模型，只跑规则
    no_models: list[str] = []
    # 检查模型输出时，它回答的那个提问。只交给检测模型参考，规则层不检查
    prompt: str = Field("", max_length=20_000)


def create_app(settings: Settings | None = None) -> FastAPI:
    # 检测引擎不需要哈希密钥和服务令牌，只要自己的令牌就能启动
    token = settings.detection_token if settings else os.environ.get("AIGS_DETECTION_TOKEN", "") or Settings().detection_token
    engine = Engine(guard.from_env())
    app = FastAPI(title="AIGS 检测引擎", docs_url=None, redoc_url=None, openapi_url=None)

    def service(x_aigs_service: str = Header("")):
        if not hmac.compare_digest(x_aigs_service.encode(), token.encode()):
            raise HTTPException(401, "服务令牌不正确")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "tiers": ["rules", *[g.name for g in engine.guards]]}

    @app.get("/readyz")
    def readyz():
        return {"status": "ready"}

    metrics.expose(app, "detection", os.environ.get("AIGS_METRICS_TOKEN", ""))

    @app.post("/v1/detect", dependencies=[Depends(service)])
    async def detect(req: DetectRequest):
        return await engine.detect([i.model_dump() for i in req.items], req.detectors, req.keywords, req.prompt, req.no_models)

    return app
