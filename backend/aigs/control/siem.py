"""把审计事件转发到客户 SIEM：Syslog（CEF 格式）或 HTTP。按序号记录进度，中断后从断点续传。"""
import json
import logging
import os
import socket
import threading
from datetime import datetime
from urllib.parse import urlparse

import httpx
from sqlalchemy import select

from . import db

log = logging.getLogger("aigs.siem")
SEVERITY = {"low": 3, "medium": 6, "high": 9}


def _ext(v) -> str:
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", "\\n")


def _head(v) -> str:
    return str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def to_cef(e: dict) -> str:
    sig = e.get("rule_id") or e.get("action") or e["event_type"]
    name = e.get("rule_name") or e.get("detail") or e.get("action") or e["event_type"]
    ext = {
        "rt": int(datetime.fromisoformat(e["ts"]).timestamp() * 1000), "externalId": e["id"], "suser": e.get("user_id"), "act": e.get("effect"),
        "outcome": e.get("decision"), "app": e.get("app_id"), "cs1Label": "traceId", "cs1": e.get("trace_id"), "cs2Label": "agent", "cs2": e.get("agent_id"),
        "cs3Label": "tool", "cs3": "/".join(x for x in (e.get("server"), e.get("tool")) if x), "cs4Label": "checkpoint", "cs4": e.get("checkpoint"),
        "cs5Label": "mode", "cs5": e.get("mode"), "cs6Label": "contentHash", "cs6": e.get("content_hash"), "aigsTenant": e.get("tenant"), "msg": e.get("detail"),
    }
    body = " ".join(f"{k}={_ext(v)}" for k, v in ext.items() if v not in (None, ""))
    return f"CEF:0|AIGS|AI Guard Suite|0.1.0|{_head(sig)}|{_head(name)}|{SEVERITY.get(e.get('severity'), 1)}|{body}"


class Forwarder(threading.Thread):
    def __init__(self, store: db.Store, url: str, token_env: str = ""):
        super().__init__(daemon=True, name="siem")
        self.store, self.url, self.token_env = store, urlparse(url), token_env
        if self.url.scheme not in ("syslog", "syslog+tcp", "http", "https"):
            raise RuntimeError("AIGS_SIEM_URL 只支持 syslog://、syslog+tcp://、http(s)://")
        self.stop_flag = threading.Event()
        self.healthy = True

    def _send(self, payloads: list[dict]):
        if self.url.scheme.startswith("http"):
            headers = {"Authorization": f"Bearer {os.environ[self.token_env]}"} if self.token_env else {}
            httpx.post(self.url.geturl(), json=payloads, headers=headers, timeout=10).raise_for_status()
            return
        host = socket.gethostname()
        lines = [f"<134>1 {e['ts']} {host} aigs - - - {to_cef(e)}".encode() for e in payloads]
        addr = (self.url.hostname, self.url.port or 514)
        if self.url.scheme == "syslog+tcp":
            with socket.create_connection(addr, timeout=5) as s:
                s.sendall(b"".join(x + b"\n" for x in lines))
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                for x in lines:
                    s.sendto(x, addr)

    def step(self) -> int:
        with self.store.read() as c:
            cursor = int(self.store.get_kv(c, "siem_cursor", "0"))
            rows = c.execute(select(db.events.c.seq, db.events.c.payload).where(db.events.c.seq > cursor).order_by(db.events.c.seq).limit(200)).all()
        if not rows:
            return 0
        self._send([json.loads(r.payload) for r in rows])
        with self.store.write() as c:
            self.store.set_kv(c, "siem_cursor", str(rows[-1].seq))
        return len(rows)

    def run(self):
        while not self.stop_flag.is_set():
            try:
                if not self.store.lease("siem"):
                    self.stop_flag.wait(3)  # 别的控制面实例在转发
                    continue
                n = self.step()
                self.healthy = True
            except Exception as e:  # SIEM 不可达时保留进度，稍后重试
                if self.healthy:
                    log.warning("SIEM 转发失败，将重试：%s", type(e).__name__)
                self.healthy, n = False, 0
            self.stop_flag.wait(0.2 if n == 200 else 2)
