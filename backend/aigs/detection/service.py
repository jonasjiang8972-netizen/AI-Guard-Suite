import hmac

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from ..settings import Settings
from . import guard
from .engine import Engine


class Item(BaseModel):
    id: str
    text: str


class DetectRequest(BaseModel):
    items: list[Item] = Field(max_length=2000)
    detectors: list[str] = ["sensitive", "injection"]
    keywords: list[str] = []


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    engine = Engine(guard.from_env())
    app = FastAPI(title="AIGS 检测引擎", docs_url=None, redoc_url=None, openapi_url=None)

    def service(x_aigs_service: str = Header("")):
        if not hmac.compare_digest(x_aigs_service.encode(), settings.service_token.encode()):
            raise HTTPException(401, "服务令牌不正确")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "tiers": ["rules", *[g.name for g in engine.guards]]}

    @app.post("/v1/detect", dependencies=[Depends(service)])
    async def detect(req: DetectRequest):
        return await engine.detect([i.model_dump() for i in req.items], req.detectors, req.keywords)

    return app
