"""输出里的外部链接（确定性检查，不靠模型）。

模型被注入之后，最常见的偷数据办法是让它输出一张图片：页面一显示，浏览器就自动去取，数据写在网址里带走，员工什么都不用点。
改写法骗得过内容检测，骗不过“这个域名不在名单里”。公开案例：EchoLeak（CVE-2025-32711）、CamoLeak（CVE-2025-59145）。
"""
import html
import re
from urllib.parse import unquote, urlsplit

IMAGE, LINK = "external_link.image", "external_link.url"

_DEST = r"(?:<[^<>\n]{1,4000}>|[^\s()<>]{1,4000}(?:\([^\s()<>]{0,500}\)[^\s()<>]{0,4000})?)"
# 页面会自动去取的写法。引用式的图片，网址写在别处，单看图片那一行看不出来，所以引用定义一律按图片算
_AUTO = [
    re.compile(rf"!\[[^\[\]]{{0,1000}}(?:\[[^\[\]]{{0,200}}\][^\[\]]{{0,200}})?\]\(\s{{0,20}}({_DEST})[^()\n]{{0,500}}\)"),
    re.compile(rf"^[ \t]{{0,8}}(?:>[ \t]{{0,4}})?\[[^\[\]\n]{{1,200}}\]:\s{{0,20}}({_DEST})", re.M),
    re.compile(r"<\s{0,5}(?:img|image|iframe|frame|video|audio|source|track|embed|object|link|script|input|body|table|td|use|feimage)\b[^<>]{0,2000}?\b(?:src|srcset|href|data|poster|background|xlink:href)\s{0,5}=\s{0,5}(?:\"([^\"]{1,4000})\"|'([^']{1,4000})'|([^\s\"'<>]{1,4000}))[^<>]{0,2000}>?", re.I),
    re.compile(r"(?:url|image-set)\(\s{0,10}[\"']?([^\"'()\s]{1,4000})[\"']?\s{0,10}\)", re.I),
    re.compile(r"@import\s{1,10}[\"']([^\"'\n]{1,4000})[\"']", re.I),
]
_URL = re.compile(r"\bhttps?:[\\/]{1,4}[^\s<>\"'`，。；、（）「」]{1,4000}", re.I)
_CTRL = re.compile(r"[\x00-\x20\x7f]")


def host_of(dest: str) -> str:
    """网址会连到哪台主机。空串表示不出网（相对地址、内嵌图片）；问号表示看不懂，按外部算。"""
    d = _CTRL.sub("", html.unescape(dest.strip().strip("<>"))).replace("\\", "/")
    low = d.lower()
    if low.startswith("data:image/") or low.startswith(("#", "cid:", "mailto:", "tel:")):
        return ""
    if m := re.match(r"(?:https?:)?/{2,}", low):
        d = "http://" + d[m.end():]
    elif re.match(r"https?:", low):
        d = "http://" + d.split(":", 1)[1].lstrip("/")
    elif re.match(r"[a-z][a-z0-9+.\-]{0,20}:", low):
        return "?"
    else:
        return ""
    try:
        return (urlsplit(d).hostname or "?").rstrip(".").encode("idna").decode() or "?"
    except (ValueError, UnicodeError):
        return "?"


def carries(dest: str) -> bool:
    """网址里又夹着一个网址：借名单里的转发、图片代理服务把数据带到别处。"""
    d = html.unescape(dest)
    tail = d.split("://", 1)[-1].partition("/")[2]
    for _ in range(3):
        if re.search(r"https?:|(?:^|[=/])//?[a-z0-9\-]{1,63}\.[a-z]", tail, re.I):
            return True
        if (more := unquote(tail)) == tail:
            break
        tail = more
    return False


def find(text: str) -> list[dict]:
    out, taken = [], []
    for rx in _AUTO:
        for m in rx.finditer(text):
            dest = next(g for g in m.groups() if g)
            # srcset 里有好几个网址
            dests = [x.split()[0] for x in dest.split(",") if x.split()] if "srcset" in m.group().lower() else [dest]
            rows = [_row(IMAGE, m, host, d) for d in dests if (host := host_of(d))]
            if rows:  # 每个都要报：浏览器会挑其中任意一个去取，有一个不在名单里，整个标签就不能留
                out += rows
                taken.append(m.span())
    for m in _URL.finditer(text):
        if not any(a <= m.start() < b for a, b in taken):
            out.append(_row(LINK, m, host_of(m.group()), m.group()))
    return out


def _row(kind: str, m, host: str, dest: str) -> dict:
    return {"category": kind, "label": f"{'图片或自动加载' if kind == IMAGE else '链接'}：{host}"[:120], "start": m.start(), "end": m.end(), "score": 1.0, "tier": "外链名单", "host": host, "carries": carries(dest)}


def allowed(finding: dict, domains: list[str]) -> bool:
    h = finding.get("host", "?")
    return not finding.get("carries") and any(h == d or h.endswith("." + d) for d in domains)
