"""数据面公共部分：策略缓存、审计上报、检测客户端。控制面停掉时两个网关都能继续工作（架构 §8）。"""
import asyncio
import json
import logging
import os
import time
import uuid
from contextlib import suppress
from pathlib import Path

import httpx

from .. import metrics
from ..common import keyed_hash, now_iso, sha256
from ..credentials import Credentials
from ..detection.client import DetectionClient
from ..detection.normalize import SUPPORTED
from ..identity import Identity, TokenVerifier, revoked
from ..originals import seal
from ..policy.dlp import Item
from ..policy.evaluate import Posture, wants_links
from ..policy.files import Files
from ..policy.models import Agent, App, Bundle, Partner, Rule, Server
from ..settings import Settings
from ..sts import TokenService
from ..tenancy import Dispatcher, Tenant
from .shadow import Shadow
from .taint import Taints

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
        self.posture = Posture(b.rollout, b.exemptions)
        self.partners: dict[str, Partner] = {p.id: p for p in b.partners}
        self.files = Files(**b.files) if b.files else None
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


BATCH_BYTES = 4 * 2**20


class AuditEmitter:
    """异步批量上报。事件自带编号，重复上报不会重复入库。

    事件先写本地日志（journal）再放进内存，进程被强制结束也不丢，重启后补传。
    控制面不可达时，整批转到排队文件（spool），恢复后按块补传。整台机器断电仍可能丢最后几秒。
    """

    def __init__(self, settings: Settings, http: httpx.AsyncClient, component: str, credentials: Credentials | None = None):
        self.http, self.component = http, component
        self.credentials, self.original_ref = credentials, settings.original_key_ref
        self._original_key = (float("-inf"), "")
        self.hash_key, self.location = settings.hash_key, settings.location
        folder = Path(settings.data_dir)
        self.spool, self.journal = folder / f"audit-spool-{component}.jsonl", folder / f"audit-journal-{component}.jsonl"
        self.queue: list[dict] = []
        self.tenant, self.offset = settings.tenant, 0  # offset：排队文件里已经补传到哪里
        self.spooled = sum(1 for _ in self.spool.open("rb")) if self.spool.exists() else 0
        self._out = None
        if self.journal.exists():  # 上次没有正常退出
            self._rotate()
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
        self._log(e)
        self.queue.append(e)
        return e["id"]

    def _log(self, e: dict):
        if "_original" in e:  # 明文不落盘。从这份日志恢复时，原文就没有了
            e = {k: v for k, v in e.items() if k != "_original"}
            e["detail"] = "；".join(x for x in (e.get("detail"), "网关中断过，原文没有保存") if x)
        try:
            if self._out is None:
                self._out = self.journal.open("a", encoding="utf-8", buffering=1)
                os.chmod(self.journal, 0o600)
            self._out.write(json.dumps(e) + "\n")
        except OSError:  # 磁盘满了也不能影响业务，内存里还有一份
            metrics.AUDIT_DISK.labels(self.tenant, self.component).inc()

    def _rotate(self) -> Path | None:
        """把当前日志换成单独一段，和这一批事件对应；上报或转入排队文件之后再删。"""
        if self._out:
            with suppress(OSError):
                self._out.close()
            self._out = None
        part = self.journal.with_name(f"{self.journal.stem}.{uuid.uuid4().hex}.part")
        try:
            self.journal.rename(part)
        except OSError:
            return None
        return part

    def _leftovers(self, current: Path | None) -> list[Path]:
        """上次没有处理完的段：进程被强制结束，或者上报到一半被取消。"""
        return [x for x in self.journal.parent.glob(f"{self.journal.stem}.*.part") if x != current]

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
            part = self._rotate() if batch else None
            old = self._leftovers(part)
            for e in batch:
                await self._seal(e)
            if old:  # 同一条可能既在内存又在日志里，以内存里的为准
                lines = [e for x in old for line in x.read_text("utf-8").splitlines() if (e := _line(line))]
                batch = list({e["id"]: e for e in [*lines, *batch]}.values())
            # 半个代理字符写不进数据库，会让整批都存不下
            batch = [json.loads(json.dumps(e, ensure_ascii=False).encode("utf-8", "replace")) for e in batch]
            if time.monotonic() < self.retry_at and not final:
                # 控制面还没恢复：先追加到本地，不去反复读整个排队文件
                sent = self._save(batch)
            else:
                sent = await self._send(batch)
            if sent:
                for x in (part, *old):
                    if x:
                        x.unlink(missing_ok=True)

    async def _send(self, batch: list[dict]) -> bool:
        done = 0
        try:
            if self.spool.exists():
                await self._replay()
            for part in _chunks(batch, lambda e: len(json.dumps(e))):
                (await self.http.post("/internal/events", json=part)).raise_for_status()
                done += len(part)
            self.wait = 0.0
            return True
        except httpx.HTTPError:
            self.wait = min(self.wait * 2 or 1.0, 30.0)
            self.retry_at = time.monotonic() + self.wait
            return self._save(batch[done:])

    async def _replay(self):
        """排队文件可能有几百万条，按块读，不整个装进内存。中途断了从断的地方接着传。"""
        with self.spool.open("rb") as f:
            f.seek(self.offset)
            for lines in _chunks(f, len):
                events = [e for x in lines if (e := _line(x))]
                if events:
                    (await self.http.post("/internal/events", json=events)).raise_for_status()
                self.offset += sum(len(x) for x in lines)
                self.spooled = max(self.spooled - len(lines), 0)
        self.spool.unlink(missing_ok=True)
        self.offset, self.spooled = 0, 0

    def _save(self, batch: list[dict]) -> bool:
        if not batch:
            return True
        try:
            with self.spool.open("a", encoding="utf-8") as f:
                os.chmod(self.spool, 0o600)
                f.writelines(json.dumps(e) + "\n" for e in batch)
            self.spooled += len(batch)
            return True
        except OSError:
            # 写不进磁盘：放回内存等下一次，最多留 5 万条，免得把内存也占满
            metrics.AUDIT_DISK.labels(self.tenant, self.component).inc()
            self.queue = (batch + self.queue)[-50_000:]
            return False


def _chunks(items, size):
    """每块最多 200 条、4 MB。只按条数切的话，带着加密原文的一批可能超过控制面的请求上限，被拒绝后会一直重试、把后面的也堵住。"""
    part, total = [], 0
    for x in items:
        n = size(x)
        if part and (len(part) >= 200 or total + n > BATCH_BYTES):
            yield part
            part, total = [], 0
        part.append(x)
        total += n
    if part:
        yield part


def _line(text: str | bytes) -> dict | None:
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
        self.taints = Taints(self)
        self.credentials = self.policy.credentials
        self.sts = TokenService(s.sts_issuer, s.sts_ttl_seconds)
        self.sts_registered = float("-inf")
        self.verifier = TokenVerifier(s.idp_issuers, s.idp_jwks_urls, s.idp_audience, s.roles_claim, s.console_issuers, s.tenant_claim,
                             s.idp_kinds, s.idp_user_claims, s.role_map)
        self.policy.on_load = self._loaded
        self.policy.on_load(self.policy.bundle)
        self._tasks: list[asyncio.Task] = []

    def _loaded(self, b: Bundle):
        self.verifier.configure(b.tenant)
        self.detection.items = [Item.model_construct(**x) for x in (b.dlp or {}).get("items", [])]
        self.detection.links = wants_links(b.rules + b.shadow)
        self.detection.no_models = list(b.languages.off)
        self.detection.reach = max((i.reach for i in self.detection.items), default=0)
        try:
            self.sts.load(b.signing, self.settings.hash_key)
        except ValueError:
            log.error("签名密钥解不开，网关和控制面的 AIGS_HASH_KEY 不一致")

    def blocked_task(self, trace: str) -> bool:
        return self.policy.bundle.blocked_tasks.get(trace, "") > now_iso()

    def uncovered(self, langs) -> dict[str, str]:
        """没有检测模型支持的语言，以及各自怎么处理。"""
        s = self.policy.bundle.languages
        return {x: s.actions.get(x, s.default) for x in langs if x not in SUPPORTED}

    def app_for_key(self, key: str) -> App | None:
        return self.policy.apps_by_key.get(sha256(key)) if key else None

    def revoked(self, ident: Identity) -> str:
        return revoked(ident, self.policy.revocations, self.policy.disabled)

    async def register_key(self):
        """控制面还是旧版本、没有共用密钥时，用自己的密钥，并把公钥交给控制面汇总。升级完成后不再走这里。"""
        if self.sts.shared or self.policy.component != "mcp-gateway":
            return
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
        if self.sts.shared:
            return {"keys": self.policy.bundle.sts_keys}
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
