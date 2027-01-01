"""飞书和企业微信的回调都用 AES-256-CBC 加密。"""
import base64
import binascii

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .base import BadCallback


def decrypt(key: bytes, iv: bytes, data: bytes, block: int = 16) -> bytes:
    """block 是填充的块长：飞书 16，企业微信 32。"""
    if not data or len(data) % 16:
        raise BadCallback("密文长度不正确")
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    out = d.update(data) + d.finalize()
    n = out[-1]
    if not 1 <= n <= block or out[-n:] != bytes([n]) * n:
        raise BadCallback("解密失败，请检查加密密钥")
    return out[:-n]


def unbase64(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as e:
        raise BadCallback("密文格式不正确") from e
