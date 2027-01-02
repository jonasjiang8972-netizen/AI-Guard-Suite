"""Prometheus 指标（运维说明 8）。标签里只放编号，不放人名、内容和参数。

各服务在 /metrics 提供，要带 AIGS_METRICS_TOKEN；没配置这个令牌时不开放，因为两个网关的端口是对外的。
"""
import hmac
import time

from fastapi import FastAPI, Header, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram, generate_latest

REGISTRY = CollectorRegistry()
_kw = {"registry": REGISTRY}
FAST = (.001, .0025, .005, .01, .02, .05, .1, .15, .25, .5, 1, 2.5, 5)

HTTP = Counter("aigs_http_requests_total", "HTTP 请求数", ["service", "method", "status"], **_kw)
HTTP_SECONDS = Histogram("aigs_http_request_seconds", "HTTP 请求耗时，含上游", ["service"], buckets=(*FAST, 10, 30, 60), **_kw)
CHECKS = Counter("aigs_checkpoint_events_total", "检查点判定次数", ["tenant", "checkpoint", "decision", "effect"], **_kw)
CHECK_SECONDS = Histogram("aigs_checkpoint_seconds", "检查点新增的耗时", ["checkpoint"], buckets=FAST, **_kw)
DETECT_SECONDS = Histogram("aigs_detection_seconds", "网关等待检测的耗时", buckets=FAST, **_kw)
DETECT_FAILED = Counter("aigs_detection_failures_total", "没有完成的检测", ["reason"], **_kw)
BREAKER = Gauge("aigs_detection_breaker_open", "检测熔断是否打开", ["tenant", "component"], **_kw)
QUEUED = Gauge("aigs_audit_queue_events", "还没上报的审计条数，含本地排队文件", ["tenant", "component"], **_kw)
AUDIT_DISK = Counter("aigs_audit_disk_errors_total", "审计写不进本地磁盘的次数", ["tenant", "component"], **_kw)
POLICY_AGE = Gauge("aigs_policy_age_seconds", "距离上次和控制面同步策略", ["tenant", "component"], **_kw)
INGESTED = Counter("aigs_audit_ingested_total", "入库的审计条数", ["tenant"], **_kw)
INGEST_SECONDS = Histogram("aigs_audit_ingest_seconds", "一批审计入库的耗时", buckets=FAST, **_kw)
ALERTS = Gauge("aigs_open_alerts", "未处理的告警", ["tenant", "risk"], **_kw)
PENDING = Gauge("aigs_pending", "等人处理的事", ["tenant", "kind"], **_kw)
CHAIN_OK = Gauge("aigs_audit_chain_ok", "最近一次审计链校验是否通过", ["tenant"], **_kw)
CHAIN_AT = Gauge("aigs_audit_chain_verified_timestamp", "最近一次审计链校验完成的时间", ["tenant"], **_kw)
ROOM = Gauge("aigs_audit_partition_room", "现有的审计分区还能写多少条", ["tenant"], **_kw)
SIEM_LAG = Gauge("aigs_siem_lag_events", "还没转发给 SIEM 的条数", ["tenant"], **_kw)
DELIVERIES = Gauge("aigs_deliveries", "待发和发送失败的卡片、邮件", ["tenant", "status"], **_kw)
LEADER = Gauge("aigs_lease_held", "这个实例是否在做某项后台任务", ["tenant", "task"], **_kw)


class Measure:
    """记 HTTP 请求数和耗时。只按服务和状态码分，不按地址分，免得标签无限多。"""

    def __init__(self, app, service: str):
        self.app, self.service = app, service

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] in ("/metrics", "/healthz", "/readyz"):
            return await self.app(scope, receive, send)
        began, status = time.perf_counter(), 500

        async def watched(msg):
            nonlocal status
            if msg["type"] == "http.response.start":
                status = msg["status"]
            await send(msg)
        try:
            await self.app(scope, receive, watched)
        finally:
            HTTP.labels(self.service, scope["method"], str(status)).inc()
            HTTP_SECONDS.labels(self.service).observe(time.perf_counter() - began)


def expose(app: FastAPI, service: str, token: str, collect=None):
    """collect：抓取时现算的指标。"""
    app.add_middleware(Measure, service=service)

    @app.get("/metrics")
    def metrics(authorization: str = Header("")):
        if not token:
            raise HTTPException(404, "没有开放监控指标")
        if not hmac.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            raise HTTPException(401, "监控令牌不正确")
        if collect:
            collect()
        return Response(generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)
