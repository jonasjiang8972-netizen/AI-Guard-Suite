"""面向 AI 的 DLP：分级、识别库和分级处置（FR-53，网关范围）。

配置是一份整体：每个类别属于哪一级，每一级怎么处置。下发时展开成内容规则，和其他规则走同一套判定、告警、申诉和审计。
"""
import re
from typing import Literal

import regex
from pydantic import BaseModel, Field, field_validator, model_validator

from .models import Mode, Rule

TYPES = {"personal": "个人信息", "secret": "凭据和密钥", "code": "源代码", "business": "商业机密", "custom": "客户自定义"}
LEVELS = {4: ["公开", "内部", "敏感", "机密"], 5: ["公开", "内部", "敏感", "机密", "绝密"]}
# 内置识别项：类别 -> （名称, 类型, 识别方法, 默认级别）
BUILTIN = {
    "pii.cn_id": ("中国居民身份证号", "personal", "正则加校验位", 3), "pii.jp_my_number": ("日本个人番号", "personal", "正则加校验位和上下文", 3),
    "pii.us_ssn": ("美国社保号", "personal", "正则", 3), "pii.bank_card": ("银行卡号", "personal", "正则加校验位", 3), "pii.iban": ("国际银行账号", "personal", "正则加校验位", 3),
    "pii.phone": ("电话号码", "personal", "正则", 3), "pii.email": ("邮箱地址", "personal", "正则", 2),
    "secret.api_key": ("API 密钥", "secret", "固定前缀", 4), "secret.private_key": ("私钥", "secret", "固定格式", 4), "secret.token": ("登录令牌（JWT）", "secret", "固定格式", 4),
    "secret.password": ("密码", "secret", "上下文", 4), "code.source": ("源代码", "code", "语法特征", 2), "business.marked": ("标了密级的文件", "business", "密级标识", 4),
}
ACTIONS = {"redact": "脱敏", "alert": "告警", "block": "阻断"}
TEMPLATES = {
    "loose": {"name": "宽松", "about": "敏感只记录；机密脱敏并告警。不拦任何请求，适合刚开始用", "actions": {"4": ["redact", "alert"]}, "daily_limit": 50},
    "standard": {"name": "标准", "about": "敏感脱敏；机密阻断并告警。平台建议的初始设置", "actions": {"3": ["redact"], "4": ["block", "alert"]}, "daily_limit": 20},
    "strict": {"name": "严格", "about": "内部也脱敏；敏感脱敏并告警；机密阻断并告警。源代码会被打码，研发部门慎用", "actions": {"2": ["redact"], "3": ["redact", "alert"], "4": ["block", "alert"]}, "daily_limit": 10},
}
ITEM_ID = r"^[a-z0-9][a-z0-9\-]{1,39}$"


class Item(BaseModel):
    """客户自己的识别项。关键词或正则，至少给一条应命中的样例，保存时先验一遍。"""
    id: str = Field(pattern=ITEM_ID)
    name: str = Field(min_length=1, max_length=60)
    type: Literal["personal", "secret", "code", "business", "custom"] = "custom"
    level: int = Field(ge=1, le=5)
    method: Literal["keyword", "regex"] = "keyword"
    values: list[str] = Field(min_length=1, max_length=200)
    hit: str = Field(min_length=1, max_length=500)
    miss: str = Field("", max_length=500)
    enabled: bool = True

    @property
    def reach(self) -> int:
        return _reach(self)

    @field_validator("values")
    @classmethod
    def _values(cls, v):
        v = list(dict.fromkeys(x.strip() for x in v if x.strip()))
        if not v or any(len(x) < 2 or len(x) > 300 for x in v):
            raise ValueError("每个关键词或正则要在 2 到 300 字之间")
        return v

    @model_validator(mode="after")
    def _works(self):
        for v in self.values if self.method == "regex" else []:
            try:
                p = regex.compile(v)
                if p.search(""):
                    raise ValueError(f"识别项 {self.id} 的正则能匹配空内容，会把所有文字都当成命中")
                for probe in ("a" * 3000, "1" * 3000, "汉" * 3000, "a1 -" * 750):
                    list(p.finditer(probe, timeout=0.05))
            except TimeoutError as e:
                raise ValueError(f"识别项 {self.id} 的正则太慢，会拖住请求。请去掉嵌套的重复，例如 (a+)+") from e
            except regex.error as e:
                raise ValueError(f"识别项 {self.id} 的正则不正确：{e}") from e
        if not find(self, self.hit):
            raise ValueError(f"识别项 {self.id} 认不出自己的样例“{self.hit[:30]}”")
        if self.miss and find(self, self.miss):
            raise ValueError(f"识别项 {self.id} 把不该命中的样例“{self.miss[:30]}”也认成了命中")
        return self


def _reach(item: Item) -> int:
    """命中的内容大约能有多长。正则没有固定长度，按自带样例里命中的长度加一半估。"""
    if item.method == "keyword":
        return max(map(len, item.values))
    return max((b - a for a, b in find(item, item.hit)), default=0) * 3 // 2


def find(item: Item, text: str) -> list[tuple[int, int]]:
    """客户写的正则可能很慢，每条最多 50 毫秒；超时抛出 TimeoutError，由调用方当作没检查完。"""
    out = []
    if item.method == "keyword":
        low = text.lower()
        for v in item.values:
            k, at = v.lower(), low.find(v.lower())
            while at >= 0:
                out.append((at, at + len(k)))
                at = low.find(k, at + len(k))
        return out
    for v in item.values:
        out += [m.span() for m in regex.compile(v).finditer(text, timeout=0.05 + len(text) / 1_000_000) if m.end() > m.start()]
    return out


class Dlp(BaseModel):
    template: Literal["loose", "standard", "strict", "custom"] = "standard"
    # 先观察再拦截，和其他规则一样
    mode: Mode = "observe"
    grades: Literal[4, 5] = 4
    # 改过级别的内置类别
    levels: dict[str, int] = {}
    # 级别 -> 处置
    actions: dict[str, list[Literal["redact", "alert", "block"]]] = {}
    items: list[Item] = Field([], max_length=300)
    window: int = Field(50, ge=20, le=500)
    overlap: int = Field(20, ge=10, le=200)
    # 同一个人一天内命中多少次就预警
    daily_limit: int = Field(20, ge=1, le=10_000)
    version: int = 0

    @model_validator(mode="after")
    def _check(self):
        if bad := [c for c in self.levels if c not in BUILTIN]:
            raise ValueError(f"没有这个识别类别：{'、'.join(bad)}")
        top = self.grades
        if any(not 1 <= v <= top for v in [*self.levels.values(), *(i.level for i in self.items)]) or any(k not in map(str, range(1, top + 1)) for k in self.actions):
            raise ValueError(f"级别只能是 1 到 {top}")
        if self.overlap >= self.window:
            raise ValueError("重叠长度要小于窗口大小")
        if len({i.id for i in self.items}) != len(self.items):
            raise ValueError("识别项的编号有重复")
        if {"redact", "block"} & set(self.actions.get("1", [])):
            raise ValueError("公开级不能设脱敏或阻断，否则正常内容也会被改")
        return self

    def level_of(self, category: str) -> int:
        return self.levels.get(category, BUILTIN[category][3])

    def rules(self) -> list[Rule]:
        """每一级在输入、工具返回、输出三处各一条规则。没有处置的级别也生成只记录的规则，事件里才看得到级别。"""
        out = []
        for lv in range(2, self.grades + 1):
            cats = [c for c in BUILTIN if self.level_of(c) == lv] + [f"dlp.{i.id}" for i in self.items if i.enabled and i.level == lv]
            acts = self.actions.get(str(lv), [])
            if not cats:
                continue
            act = "deny" if "block" in acts else "redact" if "redact" in acts else "log"
            mode = "observe" if self.mode == "observe" else "block" if act != "log" and self.mode == "block" else "alert" if "alert" in acts else "observe"
            for cp, where in (("C1", "输入"), ("C3", "工具返回"), ("C4", "输出")):
                out.append(Rule(id=f"dlp.{cp.lower()}.l{lv}", name=f"DLP {where}：{LEVELS[self.grades][lv - 1]}", checkpoint=cp, kind="content", categories=cats, action=act, mode=mode, alert="alert" in acts,
                                severity="high" if lv >= 4 else "medium" if lv == 3 else "low", version=self.version))
        return out


def level_name(rule_id: str, grades: int = 4) -> str:
    m = re.fullmatch(r"dlp\.c\d\.l(\d)", rule_id)
    return LEVELS[grades][int(m.group(1)) - 1] if m else ""
