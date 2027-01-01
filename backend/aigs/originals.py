"""原文的加密（设计 PRD §10“日志里提示词的隐私处理”）。

默认不存原文。给某个应用单独开启后，网关把命中规则的那几次请求的原文加密，再随审计一起上报；控制面只存密文，
查看要先取得双人授权。密钥在客户的凭据产品里，网关和控制面都只有引用。
"""
import base64
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# 一次最多存这么多字，防止一个超长请求占满库
LIMIT = 20_000


def _key(secret: str) -> bytes:
    return hashlib.sha256(b"aigs-original:" + secret.encode()).digest()


def key_id(secret: str) -> str:
    """用来认出是哪把密钥加密的，推不回密钥。"""
    return hashlib.sha256(b"kid:" + _key(secret)).hexdigest()[:12]


def seal(secret: str, text: str, bind: str) -> dict:
    """bind 是事件编号和应用：密文换到别的事件上就解不开。"""
    nonce = os.urandom(12)
    data = AESGCM(_key(secret)).encrypt(nonce, text[:LIMIT].encode(), bind.encode())
    return {"kid": key_id(secret), "nonce": base64.b64encode(nonce).decode(), "data": base64.b64encode(data).decode(), "cut": len(text) > LIMIT}


def unseal(secret: str, box, bind: str) -> str:
    if box.kid != key_id(secret):
        raise ValueError("加密用的密钥已经更换，这条原文解不开了")
    try:
        return AESGCM(_key(secret)).decrypt(base64.b64decode(box.nonce), base64.b64decode(box.data), bind.encode()).decode()
    except (InvalidTag, ValueError) as e:
        raise ValueError("这条原文的密文已损坏或被改动") from e
