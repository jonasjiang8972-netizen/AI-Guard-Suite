"""IM 通道的公共部分：通道配置、卡片内容、回调结果。每家 IM 一个适配器，只负责三件事：推送、校验回调、回应点击。

平台和 IM 之间只有这一层接触：换一家 IM 只加一个适配器，审批流程不用改（架构 §28）。
"""
import time
from dataclasses import dataclass, field
from typing import Literal

import httpx
from pydantic import BaseModel, Field, model_validator

# 回调时间戳允许的偏差
WINDOW = 300
KINDS = {"generic": "通用接口", "feishu": "飞书", "dingtalk": "钉钉", "wecom": "企业微信", "teams": "Teams"}
# 每家必须填的项。带 _ref 的是凭据引用，值在客户的凭据产品里（FR-51）
NEEDS = {
    "generic": {"url": "推送地址", "secret_ref": "签名密钥"},
    "feishu": {"app_id": "App ID", "secret_ref": "App Secret", "token_ref": "Verification Token", "key_ref": "Encrypt Key"},
    "dingtalk": {"app_id": "AppKey", "secret_ref": "AppSecret", "key_ref": "回调签名密钥", "template_id": "卡片模板 ID", "route_key": "回调路由键"},
    "wecom": {"app_id": "企业 ID", "agent_id": "应用 AgentId", "secret_ref": "应用 Secret", "token_ref": "回调 Token", "key_ref": "回调 EncodingAESKey"},
    "teams": {"app_id": "机器人 App ID", "tenant": "租户 ID", "secret_ref": "机器人密钥"},
}
# 只有收回调才用得到，链接方式可以不填
CALLBACK_ONLY = {"feishu": {"token_ref", "key_ref"}, "dingtalk": {"key_ref", "route_key"}, "wecom": {"token_ref", "key_ref"}}
BASE = {"feishu": "https://open.feishu.cn", "dingtalk": "https://api.dingtalk.com", "wecom": "https://qyapi.weixin.qq.com", "teams": "https://smba.trafficmanager.net/teams"}


class Channel(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]{0,31}$")
    name: str = Field(min_length=1, max_length=60)
    kind: Literal["generic", "feishu", "dingtalk", "wecom", "teams"]
    # card：卡片里直接点同意或拒绝；link：卡片只带链接，进控制台审批（回调不通时用）
    mode: Literal["card", "link"] = "card"
    url: str = Field("", max_length=300)
    app_id: str = Field("", max_length=128)
    agent_id: str = Field("", pattern=r"^\d{0,20}$")
    tenant: str = Field("", pattern=r"^[A-Za-z0-9.\-]{0,128}$")
    template_id: str = Field("", max_length=128)
    route_key: str = Field("", max_length=128)
    secret_ref: str = Field("", max_length=400)
    token_ref: str = Field("", max_length=400)
    key_ref: str = Field("", max_length=400)

    @model_validator(mode="after")
    def _complete(self):
        skip = CALLBACK_ONLY.get(self.kind, set()) if self.mode == "link" else set()
        if missing := [label for k, label in NEEDS[self.kind].items() if k not in skip and not getattr(self, k)]:
            raise ValueError("还缺：" + "、".join(missing))
        if self.url and not self.url.startswith(("http://", "https://")):
            raise ValueError("地址要以 https:// 开头")
        return self

    @property
    def base(self) -> str:
        return (self.url or BASE.get(self.kind, "")).rstrip("/")

    def refs(self) -> list[str]:
        return [r for r in (self.secret_ref, self.token_ref, self.key_ref) if r]


@dataclass
class Card:
    title: str
    # 发起人、对象、理由等，按顺序显示
    facts: list[tuple[str, str]]
    link: str = ""
    # 点按钮时原样带回来的令牌，用来认出是哪一次推送。空串表示不带按钮
    token: str = ""
    test: bool = False

    @property
    def buttons(self) -> list[tuple[str, str]]:
        """（决定, 按钮文字）"""
        return [] if not self.token else [("approve", "收到")] if self.test else [("approve", "同意"), ("reject", "拒绝")]


@dataclass
class Callback:
    headers: dict[str, str]
    query: dict[str, str]
    body: bytes


@dataclass
class Click:
    """验签通过的一次点击。"""
    token: str
    decision: str  # approve 或 reject
    who: set[str]  # 点击人在 IM 里的编号，可能有几种写法
    reference: str = ""  # IM 侧的编号，存档用
    extra: dict = field(default_factory=dict)


@dataclass
class Reply:
    """直接回给 IM 的内容。地址验证和点击结果都用它。"""
    body: bytes | str | dict = b""
    media: str = "application/json"
    status: int = 200


class ImError(Exception):
    """推送失败。信息会显示在控制台，不能带密钥。"""


class BadCallback(Exception):
    """回调没通过校验：丢弃并记入审计。"""


def fresh(timestamp: str | None, unit: int = 1):
    try:
        t = int(timestamp or "") / unit
    except ValueError as e:
        raise BadCallback("缺少时间戳") from e
    if abs(time.time() - t) > WINDOW:
        raise BadCallback("时间戳超出 5 分钟")


class Adapter:
    def __init__(self, ch: Channel, credentials, transport=None):
        self.ch, self.credentials = ch, credentials
        # IM 在外网，走系统代理；不跟随跳转，避免把凭据带到别的地址
        self.http = httpx.AsyncClient(timeout=8, transport=transport, follow_redirects=False)
        self._token, self._until = "", 0.0
        self._secrets: dict[str, tuple[float, str]] = {}

    async def secret(self, which: str = "secret_ref") -> str:
        # 在内存里留 1 分钟：回调入口谁都能请求，不能每来一次就去敲一次凭据产品
        if (hit := self._secrets.get(which)) and time.monotonic() - hit[0] < 60:
            return hit[1]
        try:
            value = await self.credentials.get(getattr(self.ch, which))
        except ValueError as e:
            raise ImError(str(e)) from e
        self._secrets[which] = (time.monotonic(), value)
        return value

    def forget(self):
        """出错后重新登录、重新取密钥，可能刚轮换过。"""
        self._token, self._secrets = "", {}

    async def call(self, method: str, url: str, **kw) -> dict:
        try:
            r = await self.http.request(method, url, **kw)
        except httpx.HTTPError as e:
            raise ImError(f"连不上{KINDS[self.ch.kind]}") from e
        try:
            data = r.json() if r.content else {}
        except ValueError:
            data = {}
        if r.status_code >= 300:
            hint = data.get("message") or data.get("msg") or data.get("error_description") or "" if isinstance(data, dict) else ""
            raise ImError(f"{KINDS[self.ch.kind]}返回 HTTP {r.status_code}" + (f"：{str(hint)[:160]}" if hint else ""))
        return data if isinstance(data, dict) else {}

    async def login(self) -> str:
        """用应用密钥换访问令牌，到期前复用。"""
        if not self._token or time.monotonic() > self._until:
            self._token, ttl = await self._login()
            self._until = time.monotonic() + max(ttl - 300, 60)
        return self._token

    async def _login(self) -> tuple[str, int]:
        return "", 0

    async def check(self):
        """连得上、密钥对不对。有问题就抛 ImError。"""
        self.forget()
        await self.login()

    async def push(self, card: Card, to: str) -> str:
        """推送给一个人，返回 IM 的消息编号。"""
        raise NotImplementedError

    async def parse(self, cb: Callback) -> Click | Reply:
        """先验签再解析。没通过抛 BadCallback；地址验证这类不是点击的请求直接返回 Reply。"""
        raise NotImplementedError

    def answer(self, click: Click, text: str, ok: bool) -> Reply:
        """告诉点击的人结果。"""
        return Reply({})

    async def after(self, click: Click, text: str):
        """回应之后再更新卡片，只有少数 IM 需要。"""

    async def aclose(self):
        await self.http.aclose()
