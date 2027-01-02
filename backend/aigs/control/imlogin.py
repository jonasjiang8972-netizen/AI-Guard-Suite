"""没有标准 OIDC 的登录：飞书（Lark）、钉钉、企业微信。

只用于登录控制台。这几家发的令牌别的系统校验不了，网关认不了：网关前面要有标准 OIDC 的身份系统（阿里云 IDaaS、Authing、Keycloak 等，都能接这几家当登录源）。
接口地址按各家公开文档写，还没有用真实企业账号核对过。
"""
import json
from urllib.parse import urlencode

import httpx

from .access import ROLES

KINDS = {"feishu": "飞书", "lark": "Lark", "dingtalk": "钉钉", "wecom": "企业微信"}


class IMLoginError(Exception):
    def __init__(self, code: str, why: str):
        self.code = code
        super().__init__(why)


def _pick(d: dict, keys: str) -> str:
    """keys 用逗号隔开，取第一个有值的。"""
    return next((str(d[k]) for k in keys.split(",") if d.get(k)), "")


class Provider:
    code_param = "code"
    pkce = False
    fields = "user_id"  # 默认用哪个字段当员工编号

    def __init__(self, s):
        self.kind, self.id, self.secret, self.corp, self.agent = s.login_kind, s.oidc_client_id, s.oidc_client_secret, s.login_corp, s.login_agent
        self.fields = s.login_user_field or self.fields
        self.issuer = f"{self.kind}:{self.corp}"

    def authorize(self, callback: str, state: str, challenge: str) -> str:
        raise NotImplementedError

    async def profile(self, h: httpx.AsyncClient, code: str, callback: str, verifier: str) -> dict:
        """换出这个人的资料，并确认他是本企业的成员。"""
        raise NotImplementedError

    async def _call(self, h: httpx.AsyncClient, method: str, url: str, what: str, **kw) -> dict:
        try:
            r = await h.request(method, url, **kw)
            data = r.json()
        except (httpx.HTTPError, ValueError) as e:
            raise IMLoginError("failed", f"{what}失败：{type(e).__name__}") from e
        # 各家失败时也可能返回 200，要看里面的错误码
        bad = data.get("code") if isinstance(data, dict) and "code" in data else data.get("errcode") if isinstance(data, dict) else "格式不对"
        if r.status_code >= 400 or bad not in (None, 0, "0"):
            raise IMLoginError("failed", f"{what}失败：{str(bad or r.status_code)[:60]}")
        return data

    async def claims(self, h: httpx.AsyncClient, code: str, callback: str, verifier: str) -> dict:
        if not code:
            raise IMLoginError("denied", f"{KINDS[self.kind]}没有返回授权码")
        p = await self.profile(h, code, callback, verifier)
        uid = _pick(p, self.fields)
        if not uid:
            raise IMLoginError("failed", f"{KINDS[self.kind]}没有返回 {self.fields}，认不出是哪个员工。检查应用有没有读取这个字段的权限")
        return {"iss": self.issuer, "sub": uid, "base_sub": uid, **{k: str(v) for k, v in {"name": _pick(p, "name,nick"), "email": _pick(p, "enterprise_email,biz_mail,email")}.items() if v}}


class Feishu(Provider):
    pkce = True

    @property
    def _site(self) -> str:
        return "larksuite.com" if self.kind == "lark" else "feishu.cn"

    def authorize(self, callback, state, challenge):
        return f"https://accounts.{self._site}/open-apis/authen/v1/authorize?" + urlencode({
            "client_id": self.id, "response_type": "code", "redirect_uri": callback, "state": state, "code_challenge": challenge, "code_challenge_method": "S256"})

    async def profile(self, h, code, callback, verifier):
        api = f"https://open.{self._site}/open-apis/authen"
        t = await self._call(h, "POST", f"{api}/v2/oauth/token", "换取令牌", json={
            "grant_type": "authorization_code", "client_id": self.id, "client_secret": self.secret, "code": code, "redirect_uri": callback, "code_verifier": verifier})
        p = (await self._call(h, "GET", f"{api}/v1/user_info", "读取员工资料", headers={"authorization": f"Bearer {t.get('access_token', '')}"})).get("data") or {}
        if p.get("tenant_key") != self.corp:
            raise IMLoginError("tenant", "登录的不是本企业的账号")
        return p


class DingTalk(Provider):
    code_param = "authCode"
    fields = "userid"

    def authorize(self, callback, state, challenge):
        return "https://login.dingtalk.com/oauth2/auth?" + urlencode({
            "client_id": self.id, "response_type": "code", "redirect_uri": callback, "state": state, "scope": "openid corpid", "prompt": "consent", "corpId": self.corp})

    async def profile(self, h, code, callback, verifier):
        api = "https://api.dingtalk.com/v1.0"
        t = await self._call(h, "POST", f"{api}/oauth2/userAccessToken", "换取令牌", json={"clientId": self.id, "clientSecret": self.secret, "code": code, "grantType": "authorization_code"})
        if t.get("corpId") != self.corp:
            raise IMLoginError("tenant", "登录时选的不是本企业")
        me = await self._call(h, "GET", f"{api}/contact/users/me", "读取员工资料", headers={"x-acs-dingtalk-access-token": str(t.get("accessToken", ""))})
        # 用户自己选的企业不能当成员证明：再用应用的身份到通讯录里查一次，顺便换出企业内的编号
        app = await self._call(h, "POST", f"{api}/oauth2/accessToken", "取应用令牌", json={"appKey": self.id, "appSecret": self.secret})
        try:
            found = await self._call(h, "POST", "https://oapi.dingtalk.com/topapi/user/getbyunionid", "查通讯录", params={"access_token": app.get("accessToken", "")}, json={"unionid": me.get("unionId", "")})
        except IMLoginError as e:
            raise IMLoginError("tenant", f"通讯录里没有这个人（{e}）") from e
        r = found.get("result") or {}
        if r.get("contact_type") not in (0, "0", None):
            raise IMLoginError("tenant", "这是外部联系人，不是本企业员工")
        return {**me, **r}


class WeCom(Provider):
    fields = "userid"

    def authorize(self, callback, state, challenge):
        return "https://login.work.weixin.qq.com/wwlogin/sso/login?" + urlencode({"login_type": "CorpApp", "appid": self.corp, "agentid": self.agent, "redirect_uri": callback, "state": state})

    async def profile(self, h, code, callback, verifier):
        api = "https://qyapi.weixin.qq.com/cgi-bin"
        token = (await self._call(h, "GET", f"{api}/gettoken", "取应用令牌", params={"corpid": self.corp, "corpsecret": self.secret})).get("access_token", "")
        who = await self._call(h, "GET", f"{api}/auth/getuserinfo", "读取身份", params={"access_token": token, "code": code})
        uid = who.get("userid") or who.get("UserId")
        if not uid:
            raise IMLoginError("tenant", "扫码的不是本企业成员")
        p = await self._call(h, "GET", f"{api}/user/get", "读取员工资料", params={"access_token": token, "userid": uid})
        if p.get("status") not in (1, None):
            raise IMLoginError("barred", "这个账号没有激活，或已被禁用、退出企业")
        return {**p, "userid": uid}


_CLASS = {"feishu": Feishu, "lark": Feishu, "dingtalk": DingTalk, "wecom": WeCom}


def build(s) -> Provider | None:
    """按配置选一家。没选是标准 OIDC。配置不全就不启动，不能等到有人登录才发现。"""
    if s.login_kind == "oidc":
        return None
    if s.login_kind not in _CLASS:
        raise RuntimeError(f"AIGS_LOGIN_KIND 只能是 oidc、{'、'.join(_CLASS)}，写的是 {s.login_kind!r}")
    lack = [n for n, v in (("AIGS_LOGIN_CORP（企业编号）", s.login_corp), ("AIGS_OIDC_CLIENT_ID", s.oidc_client_id or s.login_kind == "wecom"), ("AIGS_OIDC_CLIENT_SECRET", s.oidc_client_secret),
                           ("AIGS_CONSOLE_URL", s.console_url), ("AIGS_LOGIN_AGENT（企业微信应用编号）", s.login_agent or s.login_kind != "wecom")) if not v]
    if lack:
        raise RuntimeError(f"用{KINDS[s.login_kind]}登录还要配置：{'、'.join(lack)}")
    return _CLASS[s.login_kind](s)


def roles(s) -> dict[str, list[str]]:
    """IM 里没有控制台角色。第一批管理员写在配置里，其余的由受限超级管理员登录后在控制台分配。"""
    try:
        raw = {str(k): [v] if isinstance(v, str) else list(v) for k, v in json.loads(s.login_roles or "{}").items()}
    except (ValueError, AttributeError, TypeError) as e:
        raise RuntimeError('AIGS_LOGIN_ROLES 要写成 JSON，例如 {"zhang.san": "superadmin", "li.si": "auditor"}') from e
    if bad := sorted({r for v in raw.values() for r in v} - set(ROLES)):
        raise RuntimeError(f"AIGS_LOGIN_ROLES 里的角色不认识：{'、'.join(map(str, bad))}")
    return raw
