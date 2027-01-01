import hashlib
import json

FP_VERSION = 2


def fingerprint(tool: dict) -> str:
    """工具指纹：名称、描述、参数结构，以及会给人和模型看的标题和行为提示。

    不含 outputSchema：同一个 server 在新旧协议下给出的会不同。它由网关在转给 Agent 之前去掉说明文字。
    只有名称、描述、参数的工具，指纹和旧版相同，升级后不用重新审核。
    """
    core = {"name": tool.get("name"), "description": tool.get("description") or "", "inputSchema": tool.get("inputSchema") or {}}
    core |= {k: tool[k] for k in ("title", "annotations") if tool.get(k)}
    return _hash(core)


def same_tool(tool: dict, pinned: str, version: int) -> bool:
    """和登记时一样吗。version 1 是旧版登记的，没有记标题和提示，先按旧算法比；重新读取清单后换成新算法。"""
    if version >= FP_VERSION:
        return fingerprint(tool) == pinned
    return _hash({"name": tool.get("name"), "description": tool.get("description") or "", "inputSchema": tool.get("inputSchema") or {}}) == pinned


def _hash(core: dict) -> str:
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
