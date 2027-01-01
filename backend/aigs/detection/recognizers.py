"""第一层：敏感信息识别。用 Presidio 的规则识别器框架，加上自建的中日文规则和校验位。

Presidio 内置规则用 \\b 做边界，汉字与数字之间没有 \\b，"卡号4111…" 会漏掉，所以中日文场景的规则全部自建。
"""
import re

from presidio_analyzer import Pattern, PatternRecognizer
from presidio_analyzer.predefined_recognizers import IbanRecognizer

FLAGS = re.MULTILINE


def luhn(digits: str) -> bool:
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def cn_id_valid(s: str) -> bool:
    s = s.upper()
    month, day = int(s[10:12]), int(s[12:14])
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return False
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    return "10X98765432"[sum(int(c) * w for c, w in zip(s, weights, strict=False)) % 11] == s[17]


def my_number_valid(s: str) -> bool:
    body = [int(c) for c in reversed(s[:11])]
    rem = sum(d * (i + 2 if i < 6 else i - 4) for i, d in enumerate(body)) % 11
    return (0 if rem <= 1 else 11 - rem) == int(s[11])


class Checked(PatternRecognizer):
    """带校验位的识别器：校验不过直接判为未命中。"""

    def __init__(self, entity, regex, score, check=None):
        self._check = check
        super().__init__(
            supported_entity=entity, patterns=[Pattern(entity, regex, score)], supported_language="en", global_regex_flags=FLAGS
        )

    def validate_result(self, pattern_text: str):
        if self._check is None:
            return None
        return bool(self._check(re.sub(r"[\s\-‐−ー]", "", pattern_text)))


D0, D1 = r"(?<![0-9A-Za-z])", r"(?![0-9A-Za-z])"
T0 = r"(?<![A-Za-z0-9_\-])"

CATEGORY = {
    "CN_ID": "pii.cn_id", "CN_MOBILE": "pii.phone", "JP_PHONE": "pii.phone", "JP_MY_NUMBER": "pii.jp_my_number",
    "BANK_CARD": "pii.bank_card", "EMAIL": "pii.email", "IBAN_CODE": "pii.iban", "US_SSN": "pii.us_ssn",
    "API_KEY": "secret.api_key", "PRIVATE_KEY": "secret.private_key", "JWT": "secret.token", "PASSWORD": "secret.password",
}


def build() -> list:
    return [
        Checked("CN_ID", D0 + r"[1-9]\d{5}(?:18|19|20)\d{9}[\dXx]" + D1, 0.9, cn_id_valid),
        Checked("CN_MOBILE", r"(?<![0-9A-Za-z\-])(?:\+?86[ \-]?)?1[3-9]\d[ \-]?\d{4}[ \-]?\d{4}" + D1, 0.8),
        Checked("JP_PHONE", r"(?<![0-9A-Za-z\-])(?:0[5-9]0[ \-]\d{4}[ \-]\d{4}|0[5-9]0\d{8}|\+81[ \-]?\d{1,4}[ \-]\d{1,4}[ \-]\d{4}|0\d{1,4}-\d{1,4}-\d{4})" + D1, 0.8),
        # 12 位数字随机通过校验位的概率约 1/11，必须同时出现"个人番号"一类的上下文
        Checked("JP_MY_NUMBER", r"(?:マイナンバー|個人番号|My\s?Number)[^\d\n]{0,12}\K\d{4}[ \-]?\d{4}[ \-]?\d{4}" + D1, 0.9, my_number_valid),
        Checked("BANK_CARD", D0 + r"(?:\d{4}[ \-]\d{4}[ \-]\d{4}[ \-]\d{1,7}|3[47]\d{2}[ \-]\d{6}[ \-]\d{5}|(?:4|5[1-5]|2[2-7]|35|62|3[47])\d{11,17})" + D1, 0.85, luhn),
        Checked("EMAIL", r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,24}(?![A-Za-z0-9])", 0.8),
        Checked("API_KEY", T0 + r"(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_\-]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|sk-[A-Za-z0-9_\-]{20,}|AIza[0-9A-Za-z_\-]{35}|LTAI[A-Za-z0-9]{12,26})", 0.95),
        Checked("PRIVATE_KEY", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----(?:[\s\S]{0,8000}?-----END (?:[A-Z]+ )*PRIVATE KEY-----|[\s\S]{0,8000})", 1.0),
        Checked("JWT", T0 + r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", 0.95),
        Checked("PASSWORD", r"(?i:password|passwd|pwd|secret|api[_\-]?key|access[_\-]?token|密码|口令|密钥|パスワード)[\"']?\s*(?:[:：=]|是|为|は)\s*[\"']?\K[^\s\"'，。,;；]{8,64}", 0.75),
        IbanRecognizer(),
        # Presidio 自带的社保号规则没有上下文时最高 0.5 分，到不了生效线
        Checked("US_SSN", D0 + r"(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}" + D1, 0.75),
        Checked("US_SSN", r"(?i:\bSSN\b|social\s+security)[^\d\n]{0,20}\K(?!000|666|9\d\d)\d{3}[ \-]?(?!00)\d{2}[ \-]?(?!0000)\d{4}" + D1, 0.85),
    ]
