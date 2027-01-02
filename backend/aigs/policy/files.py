"""大文件和重要文件按元数据管控（FR-46）。认不出内容时，还能看大小、类型、密级标签、文件指纹和重要文件清单。

网关遇到模型消息里的附件、工具参数和返回里的二进制内容时调用。终端和浏览器插件以后用同一个函数。
"""
import base64
import binascii
import hashlib
from typing import Literal

from pydantic import BaseModel, Field, field_validator

RULE = "c4.file-metadata"
KEYS = ("data", "blob", "file_data", "image_url", "input_audio", "content_base64")
_MAGIC = [(b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"\xd0\xcf\x11\xe0", "office"), (b"\x89PNG", "image"), (b"\xff\xd8\xff", "image"), (b"GIF8", "image"), (b"RIFF", "media"), (b"ID3", "media"), (b"7z\xbc\xaf", "archive"), (b"Rar!", "archive"), (b"\x1f\x8b", "archive"), (b"MZ", "program"), (b"\x7fELF", "program")]
TYPES = {"pdf": "PDF", "zip": "压缩包或 Office 文档", "office": "旧版 Office 文档", "image": "图片", "media": "音频或视频", "archive": "压缩包", "program": "程序", "other": "其他"}


class Marked(BaseModel):
    sha256: str = Field(pattern="^[0-9a-f]{64}$")
    name: str = Field(min_length=1, max_length=200)
    level: int = Field(ge=1, le=5)


class Files(BaseModel):
    max_mb: int = Field(0, ge=0, le=1024)  # 0 表示不限
    types: list[Literal["pdf", "zip", "office", "image", "media", "archive", "program", "other"]] = []  # 不许发送的类型
    from_level: int = Field(3, ge=1, le=5)  # 重要文件清单里这一级及以上不许发送
    marked: list[Marked] = Field([], max_length=20_000)

    @field_validator("marked")
    @classmethod
    def _once(cls, v):
        if len({m.sha256 for m in v}) != len(v):
            raise ValueError("重要文件清单里有重复的指纹")
        return v


def kind_of(raw: bytes) -> str:
    return next((k for m, k in _MAGIC if raw.startswith(m)), "other")


def judge(raw: bytes, f: Files) -> str:
    """不该发送的原因，空串表示没有。"""
    digest = hashlib.sha256(raw).hexdigest()
    if (m := next((m for m in f.marked if m.sha256 == digest), None)) and m.level >= f.from_level:
        return f"重要文件“{m.name}”（{m.level} 级）"
    if f.max_mb and len(raw) > f.max_mb * 2**20:
        return f"文件 {len(raw) / 2**20:.1f} MB，超过 {f.max_mb} MB"
    return f"不许发送的类型：{TYPES[k]}" if (k := kind_of(raw)) in f.types else ""


def find(node, out: list[bytes] | None = None) -> list[bytes]:
    """取出 JSON 里的 base64 内容，包括 data: 开头的地址。"""
    out = [] if out is None else out
    for k, v in node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ():
        if isinstance(v, str) and (v.startswith("data:") and ";base64," in v[:200] or k in KEYS and len(v) >= 16):
            try:
                out.append(base64.b64decode(v.rpartition(";base64,")[2] if v.startswith("data:") else v, validate=True))
            except (binascii.Error, ValueError):
                pass
        elif isinstance(v, dict | list):
            find(v, out)
    return out


def scan(node, f: Files | None) -> str:
    return next((why for raw in find(node) if (why := judge(raw, f))), "") if f else ""
