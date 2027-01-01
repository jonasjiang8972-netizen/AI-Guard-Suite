import hashlib
import json


def fingerprint(tool: dict) -> str:
    """工具指纹：名称、描述、参数结构。不含 outputSchema，同一个 server 在新旧协议下给出的 outputSchema 会不同。"""
    core = {"name": tool.get("name"), "description": tool.get("description") or "", "inputSchema": tool.get("inputSchema") or {}}
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
