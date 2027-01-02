"""从结构化数据里取出要检测的值，检测后再写回原位置。"""
import json
import re

# 值本身看不出含义、要靠字段名才认得出来的敏感字段
_NAMED = re.compile(r"pass|pwd|secret|token|api[_\-]?key|access[_\-]?key|密码|口令|密钥|パスワード|個人番号|マイナンバー|my_?number", re.I)
# 字段名本身就说明值是密钥的。检测规则认的词少一些，统一换成它认得的“password”。
# 只列完整的名字：nextPageToken、passenger 这类含有 token、pass 的字段不是密钥
_SECRET = {"pass", "passwd", "password", "pwd", "secret", "token", "apikey", "apitoken", "accesstoken", "refreshtoken", "authtoken", "sessiontoken", "bearertoken", "idtoken",
           "clientsecret", "appsecret", "secretkey", "accesskey", "accesskeysecret", "secretaccesskey", "privatekey"}
_RECIPIENT = re.compile(r"(?:to|cc|bcc|reply_?to|recipients?|receivers?|to_?(?:emails?|address(?:es)?|users?|numbers?|phones?)|(?:cc|bcc)_?(?:emails?|address(?:es)?)|emails?|phones?|phone_?numbers?|mobiles?|收件人|抄送|宛先)", re.I)
_MIN_NUMBER = 10**7  # 更短的数字不可能是手机号、卡号或证件号

# 只在 MCP 返回的信封位置跳过；业务数据（structuredContent）里的同名字段照常检测
ENVELOPE_KEYS = {"uri", "mimeType", "blob", "data", "type", "nextCursor", "resultType", "protocolVersion", "requestState"}


class Slots:
    def __init__(self, root, envelope: bool = False):
        self.items: list[tuple] = []  # (容器, 键, 前缀, 原文)
        self.names: list[str] = []  # 每个值所在的字段名；列表里的值用列表的字段名
        self.has_binary = False
        self._walk(root, envelope)
        self.values = [x[3] for x in self.items]
        self.texts = [x[2] + x[3] for x in self.items]

    def _walk(self, node, envelope: bool, name: str = ""):
        pairs = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
        for k, v in pairs:
            if envelope and k in ENVELOPE_KEYS:
                self.has_binary |= k in ("blob", "data")
                continue
            if isinstance(v, str):
                text = v
            elif isinstance(v, int | float) and not isinstance(v, bool) and abs(v) >= _MIN_NUMBER:
                text = str(int(v)) if v == v and abs(v) != float("inf") and v == int(v) else str(v)
            else:
                self._walk(v, envelope and k != "structuredContent", k if isinstance(k, str) else name)
                continue
            if text:
                # 带上字段名送检，"password": "xxx" 这类值才认得出来
                secret = isinstance(k, str) and re.sub(r"[_\-\s]", "", k).lower() in _SECRET
                self.names.append(k if isinstance(k, str) else name)
                self.items.append((node, k, "password: " if secret else f"{k}: " if isinstance(k, str) and _NAMED.search(k) else "", text))

    def localize(self, detected: list[dict]) -> list[dict]:
        """把命中位置从"带字段名的文本"换算回值本身。"""
        for (_, _, prefix, text), item in zip(self.items, detected, strict=True):
            n = len(prefix)
            item["findings"] = [{**f, "start": max(f["start"] - n, 0), "end": min(f["end"] - n, len(text))} for f in item["findings"] if f["end"] > n]
        return detected

    def spare_recipients(self, detected: list[dict]):
        """收件人地址不能打码，打了码就发到别的地方去了。能不能发给他由授权规则管。只放过整个值就是地址的，夹在地址后面的别的内容照查。"""
        for name, text, item in zip(self.names, self.values, detected, strict=True):
            if _RECIPIENT.fullmatch(name):
                fs = [f for f in item["findings"] if f["category"] in ("pii.email", "pii.phone")]
                rest = text
                for f in sorted(fs, key=lambda f: -f["start"]):
                    rest = rest[:f["start"]] + rest[f["end"]:]
                if fs and not re.sub(r"[\s,;<>，；]", "", rest):
                    item["findings"] = [f for f in item["findings"] if f not in fs]

    def write(self, values: list[str]):
        for (node, k, _, old), new in zip(self.items, values, strict=True):
            if new != old:
                node[k] = new


_MASKED_NUMBER = re.compile(r"(?<=[:\[,\s])[\d\-]*\*[\d*\-]*(?=\s*[,\]}])")


def keep_json(original: str, redacted: str) -> str:
    """工具调用参数是 JSON 字符串。数字打码后会变成非法 JSON，给它补上引号；补不回来就整段替换，不把坏数据交给应用。"""
    if original == redacted:
        return original
    try:
        json.loads(original)
    except ValueError:
        return redacted
    for candidate in (redacted, _MASKED_NUMBER.sub(lambda m: f'"{m.group()}"', redacted)):
        try:
            json.loads(candidate)
            return candidate
        except ValueError:
            continue
    return json.dumps({"aigs": "参数含敏感内容，已移除"}, ensure_ascii=False)
