"""扫描代码库和配置里的明文密钥、MCP 配置（FR-15、FR-20）。

    AIGS_SCAN_KEY=<控制台里取> python -m aigs.scan 目录 --source 仓库名 -o report.json

报告里只有指纹和位置，没有密钥原文；在控制台"身份与令牌 > 散落密钥"导入。识别规则和 DLP 用同一套。
只扫当前文件，不扫 Git 历史。
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from .control.nhi import fingerprint
from .detection.engine import Engine

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".idea", ".tox", ".mypy_cache"}
MAX_BYTES = 1_000_000
CHUNK = 100_000
# 这些文件里，没加引号的值也是字面值；代码文件里没加引号的多半是变量名
CONFIG = {".env", ".yml", ".yaml", ".properties", ".ini", ".conf", ".cfg", ".toml", ".txt", ".tfvars"}
_PLACEHOLDER = re.compile(r"^(?:\$|%|<|\{\{|env:|vault:|os\.|process\.|System\.|secrets?\.)|^(?:x{4,}|\*{3,}|change[_-]?me|your[_-]|example|placeholder|dummy|null$|none$|true$|false$)", re.I)
_IDENTIFIER = re.compile(r"^[A-Za-z_][\w.]*(?:[(\[].*)?$")


def _real(text: str, f, suffix: str) -> bool:
    """口令类规则靠上下文猜，容易把变量名和占位符当成密钥，这里再筛一遍。"""
    value = text[f.start:f.end]
    if f.category != "secret.password":
        return True
    if _PLACEHOLDER.search(value):
        return False
    quoted = f.start > 0 and text[f.start - 1] in "\"'"
    return quoted or suffix in CONFIG or not _IDENTIFIER.match(value)


def _chunks(text: str):
    """长文件分段，段之间重叠一些，免得正好切在密钥中间。"""
    step = CHUNK - 10_000
    for start in range(0, max(len(text), 1), step):
        yield start, text[start:start + CHUNK]
        if start + CHUNK >= len(text):
            break


def _mcp(path: str, text: str, hits: list) -> list[dict]:
    """从 MCP 客户端配置里找出服务。只记名字和指向，参数里可能有密钥，不记。"""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    servers = data.get("mcpServers") or data.get("servers") if isinstance(data, dict) else None
    out = []
    for name, s in servers.items() if isinstance(servers, dict) else []:
        if not isinstance(s, dict) or not (s.get("command") or s.get("url")):
            continue
        if s.get("url"):
            u = urlsplit(str(s["url"]))
            target = f"{u.scheme}://{u.hostname or ''}{f':{u.port}' if u.port else ''}{u.path}"
        else:
            target = f"本机命令 {os.path.basename(str(s['command']))}"
        body = json.dumps(s, ensure_ascii=False)
        out.append({"name": str(name)[:160], "path": path, "target": target[:300], "plain_secret": any(h in body for h in hits)})
    return out


def scan(root: Path, source: str, key: str) -> dict:
    engine = Engine()
    secrets, servers, files = {}, [], 0
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            p = Path(folder) / name
            if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_BYTES:
                continue
            raw = p.read_bytes()
            if b"\0" in raw[:4096]:
                continue
            files += 1
            text, rel = raw.decode("utf-8", "replace"), p.relative_to(root).as_posix()
            suffix = ".env" if name.startswith(".env") else p.suffix.lower()
            found = []
            for base, part in _chunks(text):
                for f in engine.rules(part, {"sensitive"}, [])[0]:
                    if f.category.startswith("secret.") and _real(part, f, suffix):
                        value = part[f.start:f.end]
                        found.append(value)
                        fp = fingerprint(key, value)
                        secrets.setdefault((fp, rel), {"fingerprint": fp, "category": f.category, "path": rel[:500], "line": text.count("\n", 0, base + f.start) + 1})
            if suffix == ".json":
                servers += _mcp(rel, text, found)
    return {"source": source, "scanned_files": files, "secrets": list(secrets.values()), "mcp_servers": servers}


def main() -> int:
    p = argparse.ArgumentParser(prog="python -m aigs.scan", description="扫描明文密钥和 MCP 配置，只输出指纹和位置")
    p.add_argument("dir", type=Path)
    p.add_argument("--source", help="来源名称，例如仓库名；不填用目录名")
    p.add_argument("-o", "--output", type=Path, default=Path("aigs-scan.json"))
    a = p.parse_args()
    key = os.environ.get("AIGS_SCAN_KEY", "")
    if not key:
        p.error("缺少环境变量 AIGS_SCAN_KEY，请在控制台“散落密钥”页面查看")
    if not a.dir.is_dir():
        p.error(f"{a.dir} 不是目录")
    report = scan(a.dir, a.source or a.dir.resolve().name, key)
    a.output.write_text(json.dumps(report, ensure_ascii=False, indent=1), "utf-8")
    print(f"扫描 {report['scanned_files']} 个文件：{len(report['secrets'])} 处明文密钥，{len(report['mcp_servers'])} 个 MCP 服务。报告：{a.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
