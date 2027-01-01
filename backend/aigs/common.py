import hashlib
import hmac
import ipaddress
import re
import secrets
from datetime import UTC, datetime

_TRACEPARENT = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def trace_id_from(headers) -> str:
    """链路编号沿用 W3C traceparent；没有就新建。"""
    m = _TRACEPARENT.match((headers.get("traceparent") or "").strip().lower())
    if m and m.group(1) != "0" * 32:
        return m.group(1)
    return secrets.token_hex(16)


def make_traceparent(trace_id: str) -> str:
    return f"00-{trace_id}-{secrets.token_hex(8)}-01"


def keyed_hash(key: str, text: str) -> str:
    return hmac.new(key.encode(), text.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def from_source(source: str, allowed: list[str]) -> bool:
    """来源是否在登记的网段里。没有登记网段时不限。"""
    if not allowed:
        return True
    try:
        ip = ipaddress.ip_address(source)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return any(ip in ipaddress.ip_network(n) for n in allowed)
