"""数据面公共部分：策略缓存、审计上报、检测客户端。控制面停掉时两个网关都能继续工作（架构 §8）。"""
import asyncio
import json
import logging
import os
import time
import uuid
from pathlib import Path

import httpx

from .. import metrics
from ..common import keyed_hash, now_iso, sha256
from ..credentials import Credentials
from ..detection.client import DetectionClient
from ..identity import Identity, TokenVerifier, revoked
from ..originals import seal
from ..policy.models import Agent, App, Bundle, Rule, Server
from ..settings import Settings
from ..sts import TokenService
from ..tenancy import Dispatcher, Tenant
from .shadow import Shadow

log = logging.getLogger("aigs.gateway")


class PolicyCache:
    def __init__(self, settings: Settings, http: httpx.AsyncClient, component: str):
        self.http, self.component = http, component
        self.path = Path(settings.data_dir) / f"policy-{component}.json"
        self.synced, self.synced_at = False, 0.0
        self.on_load = lambda _: None
        self.credentials = Credentials(tenant=settings.tenant)
        self.load(Bundle())
        if self.path.exists():
            try:
                self.load(Bundle.model_validate_json(self.path.read_text("utf-8")))
            except ValueError:
                log.warning("本地策略缓存损坏，等待控制面下发")

    def load(self, b: Bundle):
        self.bundle = b
        self.apps: dict[str, App] = {a.id: a for a in b.apps}
        self.apps_by_key: dict[str, App] = {a.key_hash: a for a in b.apps if a.key_hash}
        self.agents_by_client: dict[str, Agent] = {a.client_id: a for a in b.agents}
        self.servers: dict[str, Server] = {s.id: s for s in b.servers}
        self.rules: list[Rule] = [r for r in b.rules if r.enabled]
        self.shadow: list[Rule] = b.shadow
        self.all_rules: list[Rule] = self.rules + [r for r in b.shadow if r.enabled]
        self.builtin: dict[str, Rule] = {r.id: r for r in b.rules if r.kind == "builtin"}
        self.revocations: dict[tuple[str, str], int] = {(r.kind, r.id.lower() if r.kind == "user" else r.id): r.since for r in b.revocations}
        self.disabled: set[str] = set(b.disabled_users)
        self.credentials.load(b.connectors, b.blocked_refs)
        self.on_load(b)

    async def refresh(self) -> bool:
        try:
            r = await self.http.get("/internal/bundle", params={"revision": self.bundle.revision, "component": self.component})
            r.raise_for_status()
        except httpx.HTTPError:
            self.synced = False
            return False
        self.synced, self.synced_at = True, time.time()
        if r.status_code == 204:
            return False
        bundle = Bundle.model_validate(r.json())
        self.load(bundle)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(bundle.model_dump_json(), "utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)
        return True


class AuditEmitter:
    """异步批量上报；控制面不可达时写本地文件排队，恢复后补传。事件自带编号，重复上报不会重复入库。"""

    def __init__(self, settings: Settings, http: httpx.AsyncClient, component: str, credentials: Credentials | None = None):
        self.http, self.component = http, component
        self.credentials, self.original_ref = credentials, settings.original_key_ref
        self._original_key = (float("-inf"), "")
        self.hash_key, self.location = settings.hash_key, settings.location
        self.spool = Path(settings.data_dir) / f"audit-spool-{component}.jsonl"
        self.queue: list[dict] = []
        self.tenant, self.spooled = settings.tenant, 0
        self.lock = asyncio.Lock()
        self.retry_at, self.wait = 0.0, 0.0

    def emit(self, **e):
        e.setdefault("id", uuid.uuid4().hex)
        e.setdefault("ts", now_iso())
        e.setdefault("component", self.component)
        e.setdefault("location", self.location)
        if e.get("event_type") == "checkpoint":
            metrics.CHECKS.labels(self.tenant, e.get("checkpoint") or "", e.get("decision") or "", e.get("effect") or "").inc()
            if isinstance(e.get("latency_ms"), int | float):
                metrics.CHECK_SECONDS.labels(e.get("checkpoint") or "").observe(e["latency_ms"] / 1000)
        self.queue.append(e)
        return e["id"]

    def content_hash(self, text: str) -> str:
        return keyed_hash(self.hash_key, text) if text else ""

    async def _seal(self, e: dict):
        """原文加密后再离开这个进程。取不到密钥就不存，并在审计里说明。明文不写日志、不进本地排队文件。"""
        text = e.pop("_original", "")
        if not text:
            return
        try:
            at, key = self._original_key
            if time.monotonic() - at > 300:
                key = await self.credentials.get(self.original_ref) if self.credentials else ""
                self._original_key = (time.monotonic(), key)
            if not key:
                raise ValueError
            e["original"] = seal(key, text, f"{e['id']}|{e['app_id']}")
        except ValueError:
            e["detail"] = "；".join(x for x in (e.get("detail"), "没有取到加密密钥，原文没有保存") if x)

    async def flush(self, final: bool = False):
        async with self.lock:
            batch, self.queue = self.queue, []
            for e in batch:
                await self._seal(e)
            # 半个代理字符写不进数据库，会让整批都存不下
            batch = [json.loads(json.dumps(e, ensure_ascii=False).encode("utf-8", "replace")) for e in batch]
            if time.monotonic() < self.retry_at and not final:
                # 控制面还没恢复：先追加到本地，不去反复读整个排队文件
                self._save(batch)
                return
            pending = []
            if self.spool.exists():
                pending = [e for x in self.spool.read_text("utf-8").splitlines() if (e := _line(x))]
            todo = pending + batch
            if not todo:
                return
            try:
                for i in range(0, len(todo), 200):
                    (await self.http.post("/internal/events", json=todo[i:i + 200])).raise_for_status()
                self.spool.unlink(missing_ok=True)
                self.wait, self.spooled = 0.0, 0
            except httpx.HTTPError:
                self.wait = min(self.wait * 2 or 1.0, 30.0)
                self.retry_at = time.monotonic() + self.wait
                self._save(batch)

    def _save(self, batch: list[dict]):
        if not batch:
            return
        self.spooled += len(batch)
        with self.spool.open("a", encoding="utf-8") as f:
            os.chmod(self.spool, 0o600)
            f.writelines(json.dumps(e) + "\n" for e in batch)


def _line(text: str) -> dict | None:
    """断电时最后一行可能只写了一半，跳过它，不能让后面的都补传不了。"""
    try:
        return json.loads(text)
    except ValueError:
        return None


class Runtime:
    def __init__(self, component: str, settings: Settings | None = None, control_transport=None, detection_transport=None):
        self.settings = s = settings or Settings()
        Path(s.data_dir).mkdir(parents=True, exist_ok=True)
        self.control = httpx.AsyncClient(
            base_url=s.control_url, headers={"X-AIGS-Service": s.service_token}, timeout=5, transport=control_transport
        )
        self.policy = PolicyCache(s, self.control, component)
        self.audit = AuditEmitter(s, self.control, component, self.policy.credentials)
        self.detection = DetectionClient(
            s.detection_url, s.detection_token, s.detect_timeout_ms, s.breaker_failures, s.breaker_open_seconds, detection_transport
        )
        self.shadow = Shadow(self)
        self.credentials = self.policy.credentials
        self.sts = TokenService(s.sts_issuer, s.sts_ttl_seconds)
        self.sts_registered = float("-inf")
        self.verifier = TokenVerifier(s.idp_issuers, s.idp_jwks_urls, s.idp_audience, s.roles_claim, s.console_issuers, s.tenant_claim)
        self.policy.on_load = lambda b: self.verifier.configure(b.tenant)
        self.policy.on_load(self.policy.bundle)
        self._tasks: list[asyncio.Task] = []

    def app_for_key(self, key: str) -> App | None:
        return self.policy.apps_by_key.get(sha256(key)) if key else None

    def revoked(self, ident: Identity) -> str:
        return revoked(ident, self.policy.revocations, self.policy.disabled)

    async def register_key(self):
        """把本实例的令牌公钥交给控制面汇总，这样后端从任何一个网关都能取到全部公钥。"""
        known = any(k.get("kid") == self.sts.kid for k in self.policy.bundle.sts_keys)
        # 控制面清掉 7 天没续期的公钥，所以在册也要每小时续一次
        if known and time.monotonic() - self.sts_registered < 3600:
            return
        try:
            (await self.control.post("/internal/sts-keys", json=self.sts.jwk)).raise_for_status()
            self.sts_registered = time.monotonic()
        except httpx.HTTPError:
            self.sts_registered = float("-inf")

    def jwks(self) -> dict:
        return {"keys": [self.sts.jwk, *(k for k in self.policy.bundle.sts_keys if k.get("kid") != self.sts.kid)]}

    async def start(self):
        self.policy.load(self.policy.bundle)  # 重新启动时凭据连接已经关闭，要重建
        await self.policy.refresh()
        await self.register_key()
        self._tasks = [
            asyncio.create_task(self._loop(self.policy.refresh, self.settings.policy_poll_seconds)),
            asyncio.create_task(self._loop(self.audit.flush, 0.5)),
            asyncio.create_task(self._loop(self._flush_shadow, 2)),
            asyncio.create_task(self._loop(self.register_key, 10)),
        ]

    async def _flush_shadow(self):
        self.audit.queue += self.shadow.drain()

    async def _loop(self, fn, interval: float):
        while True:
            await asyncio.sleep(interval)
            try:
                await fn()
            except Exception:  # 后台任务不能因为一次异常停掉
                log.exception("后台任务出错")

    async def stop(self):
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await self._flush_shadow()
        await self.audit.flush(final=True)
        await self.control.aclose()
        await self.credentials.aclose()
        await self.detection.http.aclose()

    def gauges(self):
        name, t = self.policy.component, self.settings.tenant
        metrics.BREAKER.labels(t, name).set(int(self.detection.state == "open"))
        metrics.QUEUED.labels(t, name).set(len(self.audit.queue) + self.audit.spooled)
        metrics.POLICY_AGE.labels(t, name).set(time.time() - self.policy.synced_at if self.policy.synced_at else -1)

    def ready(self) -> tuple[dict, int]:
        """有策略就能工作，控制面或检测引擎暂时不通不算没就绪；一次策略都没拿到过才不能接请求。"""
        ok = self.policy.bundle.revision > 0
        return {**self.health(), "status": "ready" if ok else "unready"}, 200 if ok else 503

    def health(self) -> dict:
        return {
            "status": "ok", "policy_revision": self.policy.bundle.revision, "control_plane": self.policy.synced,
            "detection_breaker": self.detection.state,
        }


class GatewayTenants(Dispatcher):
    """网关的全部租户。清单从控制面取，存一份在本地，控制面停掉时重启也能恢复。"""

    def __init__(self, component: str, rt: Runtime, build):
        self.component, self.settings, self.build, self.rt = component, rt.settings, build, rt
        self.path = Path(rt.settings.data_dir) / f"tenants-{component}.json"
        super().__init__(build(rt))
        metrics.expose(self.apps["main"], component, rt.settings.metrics_token, lambda: [a.state.gw.rt.gauges() for a in self.apps.values()])

    async def listed(self) -> list[Tenant]:
        try:
            got = (await self.rt.control.get("/internal/tenants")).raise_for_status().json()
            self.path.write_text(json.dumps(got, ensure_ascii=False), "utf-8")
        except httpx.HTTPError:
            try:
                got = json.loads(self.path.read_text("utf-8"))
            except (OSError, ValueError):
                got = []
        return [Tenant(**x) for x in got]

    def make(self, t: Tenant):
        return self.build(Runtime(self.component, self.settings.for_tenant(t.id)))

    def refuse(self, tid: str) -> str:
        return "这个租户已停用" if tid in self.blocked else ""


def summarize_hits(hits: list[dict]) -> dict:
    """一条审计事件里可能命中多条规则，取处置最强的一条作主规则。"""
    from ..policy.evaluate import RANK
    if not hits:
        return {"rule_id": "", "rule_name": "", "rule_version": 0, "mode": "", "severity": ""}
    top = max(hits, key=lambda h: (h["enforced"], RANK.get(h["action"], 0), {"observe": 0, "alert": 1, "block": 2}[h["mode"]]))
    sev = {"low": 0, "medium": 1, "high": 2}
    return {
        **{k: top[k] for k in ("rule_id", "rule_name", "rule_version", "mode")},
        "severity": max((h["severity"] for h in hits), key=sev.__getitem__),
    }
