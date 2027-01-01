import hashlib
import hmac
import os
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


def resolve_credential(ref: str) -> str:
    """凭据引用。首批支持 env:变量名；凭据产品（安当 SMS、Vault、CyberArk）连接器按同一接口扩展。

    取回的值只在内存里使用，不写日志。
    """
    if not ref:
        return ""
    scheme, _, name = ref.partition(":")
    if scheme != "env" or not name:
        raise ValueError("凭据只能写引用，目前支持 env:变量名")
    value = os.environ.get(name, "")
    if not value:
        raise ValueError(f"凭据引用 {ref} 没有取到值")
    return value
