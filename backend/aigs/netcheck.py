"""管理员填写的地址要过的检查：不能指向云平台的元数据服务；带着凭据访问时要用 HTTPS。

内网地址本身是允许的：MCP 服务和自建模型多半就在内网。这里只看地址怎么写，不解析域名，
所以域名解析到元数据地址的情况要靠网络出口规则挡住（运维说明 3.3）。
"""
import ipaddress
import os
import socket
from urllib.parse import urlsplit

_METADATA = {"metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal"}
_METADATA_IPS = {ipaddress.ip_address(x) for x in ("100.100.100.200", "192.0.0.192", "fd00:ec2::254", "fd20:ce::254")}


def _ip(host: str):
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        try:
            # 2852039166、0xA9FEA9FE、169.254.43518 这些写法，系统也当成 IP
            ip = ipaddress.ip_address(socket.inet_aton(host))
        except (OSError, ValueError):
            return None
    return getattr(ip, "ipv4_mapped", None) or ip


def problem(url: str, secret: bool = False) -> str:
    """返回不能用的原因，空表示可以用。secret：访问时会带上凭据。"""
    try:
        u = urlsplit(url)
        host = (u.hostname or "").rstrip(".").lower()
        _ = u.port
    except ValueError:
        return "地址格式不正确"
    if u.scheme not in ("http", "https") or not host or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return "地址必须以 http:// 或 https:// 开头"
    if u.username or u.password:
        return "地址里不能写账号和密码，请改用凭据引用"
    ip = _ip(host)
    if host in _METADATA or ip and (ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip in _METADATA_IPS):
        return "不能使用云平台元数据、链路本地或组播地址"
    if secret and u.scheme == "http" and not (host == "localhost" or ip and ip.is_loopback) and os.environ.get("AIGS_ALLOW_HTTP", "").lower() != "true":
        return "访问时会带上凭据，地址要用 https://。确实只能用 http 时，在部署配置里设置 AIGS_ALLOW_HTTP=true"
    return ""
