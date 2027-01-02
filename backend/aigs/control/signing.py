"""子令牌的签名密钥：控制面统一生成，几个网关共用，按期轮换。

私钥加密后存库、加密后随策略包下发，只有 MCP 网关拿得到。新密钥提前一天公布再启用，旧密钥停用一天后才撤下，
后端缓存的公钥不会跟不上。
"""
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import serialization
from sqlalchemy import delete, insert, select, update
from sqlalchemy.engine import Connection

from ..originals import seal
from ..sts import new_key, wrap_key
from . import db, nhi

LEAD = timedelta(days=1)


def _iso(t: datetime) -> str:
    return t.isoformat(timespec="milliseconds")


def _add(store, c: Connection, at: datetime):
    kid, key, jwk = new_key()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    c.execute(insert(db.signing_keys).values(kid=kid, jwk=jwk, secret=seal(wrap_key(store.hash_key), pem, kid), active_at=_iso(at)))
    nhi.identity_event(store, c, "signing.new", kid, f"生成子令牌签名密钥，{_iso(at)[:16]} 启用")
    store.bump(c)


def rotate(store, c: Connection, days: int):
    """没有就建；快到期就准备下一把；停用满一天的删掉。每小时执行一次。"""
    t, now = db.signing_keys, datetime.now(UTC)
    rows = c.execute(select(t).order_by(t.c.active_at)).all()
    if not rows:
        return _add(store, c, now)
    last = datetime.fromisoformat(rows[-1].active_at)
    if last + timedelta(days=days) <= now + LEAD:
        at = max(last + timedelta(days=days), now + LEAD)
        c.execute(update(t).where(t.c.kid == rows[-1].kid).values(retire_at=_iso(at + LEAD)))
        _add(store, c, at)
    for r in rows:
        if r.retire_at and r.retire_at <= _iso(now):
            c.execute(delete(t).where(t.c.kid == r.kid))
            nhi.identity_event(store, c, "signing.drop", r.kid, "旧的签名密钥已撤下")
            store.bump(c)


def replace_now(store, c: Connection, actor: dict, reason: str):
    """怀疑私钥泄露时：立即换新的，旧的马上作废。已经发出去的子令牌随之失效。"""
    c.execute(delete(db.signing_keys))
    c.execute(delete(db.sts_keys))
    _add(store, c, datetime.now(UTC))
    nhi.identity_event(store, c, "signing.replace", "签名密钥", f"立即更换，旧密钥作废。{reason}", actor)


def shared(c: Connection) -> list[dict]:
    """下发给 MCP 网关的，私钥是密文。"""
    t = db.signing_keys
    return [{"kid": r.kid, "jwk": r.jwk, "secret": r.secret, "active_at": r.active_at} for r in c.execute(select(t).order_by(t.c.active_at))]


__all__ = ["replace_now", "rotate", "shared"]
