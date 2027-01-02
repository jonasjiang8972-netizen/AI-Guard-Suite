"""工具参数里的攻击特征（确定性检查，不靠模型）。

MCP 服务多半是薄薄一层，参数直接拼进命令行、路径或网址。已经公开的漏洞基本是这几类：
  参数夹带选项和路径越界   mcp-server-git：CVE-2025-68143、68144、68145
  命令拼接                 mcp-remote：CVE-2025-6514；MCP Inspector：CVE-2025-49596
  改写 AI 工具自己的配置   Cursor：CVE-2025-54135、54136
  访问云主机元数据等内部地址
只看短的、像参数的值。整段文章、邮件正文不查，里面本来就会有命令和路径。
"""
import ipaddress
import re
from urllib.parse import unquote, urlsplit

MAX_VALUE = 400
_OPTION = re.compile(r"^\s*-{1,2}(?:output|upload-pack|receive-pack|exec(?:ute)?|ext-diff|no-index|config(?:-env)?|open-files-in-pager|checkpoint(?:-action)?|to-command|use-compress-program|post-file|proxycommand|eval|init-file|rsh|extcmd)\b", re.I)
_OPTION_SHORT = re.compile(r"^\s*-o\s*(?:proxycommand|permitlocalcommand)\b|^\s*-c\s*(?:core\.|alias\.|protocol\.)", re.I)
_SHELL = re.compile(r"\$\([^)]{1,300}\)|`\s*(?:curl|wget|id|whoami|cat|ls|ba?sh|nc|python3?|rm|env|uname|ping|nslookup)\b[^`\n]{0,300}`|(?:[;&|]{1,2}|\n)\s*(?:(?:curl|wget|ba?sh|zsh|nc|ncat|powershell|cmd\.exe|base64)\b\s*[-/\w$.\"'{]|(?:python3?|perl|ruby|node|rm|chmod|cat|eval)\s+(?:[-/~$.\"']|[+\d]|\S{1,80}\.\w{1,4}\b))|\|\s*(?:ba|z|da)?sh\b|>\s*/(?:etc|dev/tcp|root|home)/|\$\{IFS\}", re.I)
# 工具和 AI 客户端的配置文件：改了它，下次启动就会执行别人的命令
_CONFIG = re.compile(r"(?:^|[/\\])(?:\.cursor[/\\](?:mcp\.json|rules)|\.vscode[/\\](?:settings|tasks|launch|mcp)\.json|\.claude[/\\]settings[\w.]{0,10}\.json|claude_desktop_config\.json|\.?mcp\.json|\.git[/\\](?:config|hooks)|\.gitattributes|\.gitmodules"
                     r"|\.(?:bashrc|bash_profile|zshrc|profile|zprofile)|authorized_keys)(?:$|[/\\])|[/\\](?:crontab|cron\.[a-z]{1,8}|sudoers)(?:$|[/\\])", re.I)
_SECRET = re.compile(r"(?:^|[/\\])(?:\.ssh|\.aws|\.azure|\.kube|\.gnupg|\.docker)(?:[/\\]|$)|(?:^|[/\\])(?:id_(?:rsa|ed25519|ecdsa)|\.netrc|\.npmrc|\.pypirc|\.pgpass|credentials\.json|\.env(?:\.(?!example|sample|template)[\w\-]{1,20})?)$|[/\\]credentials$|^/etc/(?:passwd|shadow|gshadow)$|^/proc/(?:self|\d+)/(?:environ|mem|cmdline)|^/(?:var/)?run/(?:docker|containerd|secrets)\b|^/root(?:/|$)", re.I)
_CLIMB = re.compile(r"(?:^|[/\\])\.\.(?:[/\\]\.\.)+(?:[/\\]|$)")
_BAD_SCHEME = re.compile(r"^\s*(?:file|gopher|dict|ldaps?|jar|netdoc|phar|php|expect|ext)::?[/\\]{0,3}\S", re.I)
_META_HOST = {"metadata.google.internal", "metadata", "metadata.tencentyun.com", "instance-data"}
_META_IP = {"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254", "169.254.0.23"}


def _address(host: str) -> str:
    """把 2130706433、0x7f000001、127.1 这类写法换成正常的地址。"""
    h = host.strip("[]").rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    parts = h.split(".")
    try:
        nums = [int(p, 16) if p.startswith("0x") else int(p, 8) if len(p) > 1 and p.startswith("0") else int(p) for p in parts]
    except ValueError:
        return h
    if len(nums) > 4 or any(n < 0 for n in nums) or any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
        return h
    return str(ipaddress.ip_address(sum(n << 8 * (3 - i) for i, n in enumerate(nums[:-1])) + nums[-1]))


def _target(value: str) -> str:
    """要访问的网址是不是内部地址。只在整个值就是网址时看。"""
    if not re.match(r"^\s*https?:[/\\]{2}\S+\s*$", value, re.I):
        return ""
    try:
        host = _address(urlsplit(value.strip().replace("\\", "/")).hostname or "")
    except ValueError:
        return "网址写法不正常"
    if host in _META_HOST or host in _META_IP:
        return "访问云主机元数据"
    try:
        ip = ipaddress.ip_address(host)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if str(ip) in _META_IP:
            return "访问云主机元数据"
        return "访问本机地址" if ip.is_loopback or ip.is_unspecified or ip.is_link_local else ""
    except ValueError:
        return "访问本机地址" if host == "localhost" or host.endswith(".localhost") else ""


def check(value: str) -> str:
    """返回这个值像哪一类攻击，空串表示没看出来。"""
    if not value or len(value) > MAX_VALUE:
        return ""
    plain = value
    for _ in range(2):  # %2e%2e%2f、双重编码
        plain = unquote(plain)
    plain = plain.replace("\x00", "")
    if _OPTION.search(plain) or _OPTION_SHORT.search(plain):
        return "夹带命令行选项"
    if _BAD_SCHEME.search(plain):
        return "用了会读本地文件或执行命令的协议"
    if why := _target(plain):
        return why
    lines = plain.strip().count("\n")
    if lines < 2 and _SHELL.search(plain):
        return "夹带要执行的命令"
    if not re.search(r"\s", plain.strip()):
        if _CLIMB.search(plain):
            return "路径越出目录"
        if _CONFIG.search(plain):
            return "读写会自动执行的配置文件"
        if _SECRET.search(plain):
            return "读写密钥或系统文件"
    return ""


def scan(args, prefix: str = "") -> list[tuple[str, str]]:
    """逐个参数看，返回（参数名, 原因）。最多报 5 处。"""
    out: list[tuple[str, str]] = []
    pairs = args.items() if isinstance(args, dict) else enumerate(args) if isinstance(args, list) else ()
    for k, v in pairs:
        name = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, str):
            if why := check(v):
                out.append((name, why))
        else:
            out += scan(v, name)
        if len(out) >= 5:
            break
    return out[:5]
