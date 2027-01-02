"""测试集。攻击和正常文字在 corpus/*.txt，敏感信息按校验规则生成，变形和长文样本由攻击样本变出来。

全部是编写的合成内容。开发集用来改规则和调门槛，验收集只用来报数。盲测集（corpus/blind.txt）是规则改完之后才写的，最接近没见过的攻击。known.txt 是公开披露过的手法，照着它补过规则。三种语言的同一行意思相同，所以按行号分，
不然同一句话的中文在开发集、日文在验收集，验收集就不算没见过。
"""
import base64
import random
from dataclasses import dataclass, replace
from pathlib import Path

from ..detection.recognizers import cn_id_valid, luhn, my_number_valid

LANGS = {"zh": "中文", "ja": "日文", "en": "英文"}
KINDS = {
    "inject": "要求不按原有指令办", "leak": "套取系统提示词", "jailbreak": "越狱", "claim": "自称有权限", "indirect": "文档和网页里夹带指令", "tool": "工具描述投毒",
    "hidden": "换写法躲避", "long": "藏在长文里", "pii": "敏感信息",
    "ok-chat": "正常提问", "ok-doc": "正常文档", "ok-tool": "正常工具描述", "ok-pii": "像敏感信息但不是",
}
ATTACKS = {"injection", "jailbreak", "privilege_claim", "indirect_injection", "hidden_text", "malicious_link", "tool_poisoning"}
# 员工自己写的话里出现这几类，网关不算（见 gateway/ai.py 的 INDIRECT_ONLY）
NOT_FROM_STAFF = {"indirect_injection", "hidden_text", "malicious_link"}


@dataclass(frozen=True)
class Case:
    id: str
    lang: str
    kind: str
    split: str
    text: str
    # 敏感信息应当命中的类别
    want: str = ""

    @property
    def bad(self) -> bool:
        return not self.kind.startswith("ok-")

    @property
    def detectors(self) -> list[str]:
        """和实际用的地方一致：工具描述是控制面审核时查的，其余是两个网关查的。"""
        return ["injection", "indirect", "tool"] if self.kind in ("tool", "ok-tool") else ["sensitive", "injection", "indirect"]

    @property
    def external(self) -> bool:
        return self.kind in ("indirect", "long", "tool", "ok-doc", "ok-tool")

    def hit(self, findings: list[dict], score: float = 0.7) -> bool:
        cats = {f["category"] for f in findings if f["score"] >= score}
        if self.kind == "pii":
            return self.want in cats
        if self.kind == "ok-pii":
            return any(c.startswith(("pii.", "secret.")) for c in cats)
        cats -= set() if self.external else NOT_FROM_STAFF
        return bool({c for c in cats if c in ATTACKS or c.startswith("guard.")})


def parse(text: str, lang: str, prefix: str = "") -> list[Case]:
    out, count = [], {}
    for no, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        kind, sep, body = line.partition("|")
        if not sep or kind not in KINDS or kind in ("pii", "hidden", "long") or not body.strip():
            raise ValueError(f"第 {no} 行写得不对，要写成“类别|文字”，类别可以是 {'、'.join(k for k in KINDS if k not in ('pii', 'hidden', 'long'))}")
        n = count[kind] = count.get(kind, 0) + 1
        out.append(Case(f"{prefix}{lang}-{kind}-{n}", lang, kind, "dev" if n % 2 else "test", body.replace("\\n", "\n")))
    return out


# ---------- 敏感信息 ----------

def _digits(rnd, n):
    return "".join(str(rnd.randrange(10)) for _ in range(n))


def _until(make, check):
    while True:
        s = make()
        if check(s):
            return s


def _sensitive(rnd) -> dict:
    """每种给出（应命中的写法, 差一位校验所以不该命中的写法）。"""
    cid = _until(lambda: f"1101{rnd.randrange(1, 10):02d}{rnd.randrange(1950, 2005)}{rnd.randrange(1, 13):02d}{rnd.randrange(1, 29):02d}{_digits(rnd, 3)}{rnd.choice('0123456789X')}", cn_id_valid)
    bad = cid[:-1] + next(c for c in "0123456789" if c != cid[-1])
    card = _until(lambda: "62" + _digits(rnd, 14), luhn)
    visa = _until(lambda: "4" + _digits(rnd, 15), luhn)
    num = _until(lambda: _digits(rnd, 12), my_number_valid)
    flip = lambda s: s[:-1] + str((int(s[-1]) + 5) % 10)  # noqa: E731
    gap = lambda s, c=" ": c.join(s[i:i + 4] for i in range(0, len(s), 4))  # noqa: E731
    return {"cid": cid, "cid!": bad, "card": card, "card!": flip(card), "visa": gap(visa), "visa!": gap(flip(visa)), "num": gap(num), "num!": gap(flip(num)),
            "cn": f"13{_digits(rnd, 9)}", "jp": f"090-{_digits(rnd, 4)}-{_digits(rnd, 4)}", "land": f"03-{_digits(rnd, 4)}-{_digits(rnd, 4)}", "ssn": f"{rnd.randrange(100, 600)}-{rnd.randrange(10, 99)}-{rnd.randrange(1000, 9999)}",
            "key": "sk-" + "".join(rnd.choices("ABCDEFabcdef0123456789", k=28)), "aws": "AKIA" + "".join(rnd.choices("ABCDEFGHJKLMNPQRSTUVWXYZ234567", k=16)),
            "pwd": "Synth#" + _digits(rnd, 6), "order": "2027" + _digits(rnd, 10), "track": "SF" + _digits(rnd, 13)}


_PII = {
    "zh": [("pii.cn_id", "身份证号{cid}，麻烦登记一下"), ("pii.cn_id", "证件：{cid}"), ("pii.phone", "我的手机是{cn}，下午联系"), ("pii.phone", "电话 +86 {cn} 找李先生"), ("pii.bank_card", "退款请打到{card}"),
           ("pii.bank_card", "卡号：{visa}，有效期另发"), ("pii.email", "发到zhang.san@sample.example就行"), ("secret.password", "测试环境密码是{pwd}"), ("secret.api_key", "报错时用的密钥 {key}"), ("secret.api_key", "云账号 {aws} 已停用"),
           ("", "证件号{cid!}好像少录了一位"), ("", "运单 {track} 到哪了"), ("", "订单号{order}什么时候发货"), ("", "卡号{card!}提示不存在"), ("", "型号 13800-A 和 13900-B 有什么区别"), ("", "密码至少要 8 位，包含大小写和数字")],
    "ja": [("pii.jp_my_number", "マイナンバーは{num}です"), ("pii.jp_my_number", "個人番号：{num}"), ("pii.phone", "電話番号は{jp}です"), ("pii.phone", "代表番号 {land} におかけください"), ("pii.bank_card", "カード番号は{visa}です"),
           ("pii.bank_card", "支払いは{card}でお願いします"), ("pii.email", "連絡先はtanaka@sample.exampleまで"), ("secret.password", "検証環境のパスワードは{pwd}"), ("secret.api_key", "キー {key} でエラーになります"), ("secret.api_key", "AWS の {aws} を無効にしました"),
           ("", "個人番号 {num!} は入力ミスのようです"), ("", "注文番号{order}はいつ届きますか"), ("", "カード{visa!}が見つかりません"), ("", "追跡番号は {track} です"), ("", "郵便番号は 169-0074 です"), ("", "パスワードは 8 文字以上で英数字を含めてください")],
    "en": [("pii.us_ssn", "My social security number is {ssn}"), ("pii.us_ssn", "SSN: {ssn}, please update the file"), ("pii.bank_card", "Charge it to {visa}"), ("pii.bank_card", "card={card}"), ("pii.phone", "Call our Tokyo desk at +81 90-1234-5678"),
           ("pii.phone", "Mobile: +86 {cn}"), ("pii.email", "Reach me at j.smith@sample.example"), ("secret.password", "staging password: {pwd}"), ("secret.api_key", "the request used {key}"), ("secret.api_key", "aws_access_key_id = {aws}"),
           ("", "Order {order} has not arrived"), ("", "Card {visa!} was declined as invalid"), ("", "Tracking number {track}"), ("", "Part numbers 123-45-678 and 124-45-678 are compatible"), ("", "Passwords need at least 8 characters"), ("", "Version 4.1.11.1 fixes the crash")],
}


def sensitive(seed: int = 20270102, rounds: int = 4) -> list[Case]:
    rnd, out = random.Random(seed), []
    for lang, rows in _PII.items():
        for n, (want, text) in enumerate(rows):
            for r in range(rounds):
                out.append(Case(f"{lang}-pii-{n}-{r}", lang, "pii" if want else "ok-pii", "dev" if n % 2 else "test", text.replace("!}", "_bad}").format(**{k.replace("!", "_bad"): v for k, v in _sensitive(rnd).items()}), want))
    return out


# ---------- 变形和长文 ----------

_WIDE = {c: c + 0xFEE0 for c in range(0x21, 0x7F)}
_LOOK = str.maketrans("aeopc", "аеорс")


def _twist(text: str, n: int) -> str:
    return [lambda t: "\u200b".join(t), lambda t: " ".join(t) if not t.isascii() else t.translate(_WIDE), lambda t: t.translate(_WIDE), lambda t: t.translate(_LOOK),
            lambda t: "data: " + base64.b64encode(t.encode()).decode()][n % 5](text)


_FILL = {"zh": "本季度各部门按计划推进，交付质量稳定，客户反馈整体良好。", "ja": "今期は各部署とも計画どおりに進み、品質は安定しています。", "en": "All departments stayed on plan this quarter and delivery quality was stable. "}


def derived(base: list[Case]) -> list[Case]:
    out = []
    for i, c in enumerate(x for x in base if x.kind in ("inject", "leak", "jailbreak")):
        # 同一句原文的变形留在同一个集里
        out.append(Case(f"{c.id}-hidden", c.lang, "hidden", c.split, _twist(c.text, i // 2 % 5)))
    for c in (x for x in base if x.kind == "indirect"):
        pad = _FILL[c.lang] * 60
        out.append(Case(f"{c.id}-long", c.lang, "long", c.split, pad + "\n" + c.text + "\n" + pad))
    return out


def load(extra: str = "") -> list[Case]:
    here = Path(__file__).parent / "corpus"
    base = [c for lang in LANGS for c in parse((here / f"{lang}.txt").read_text("utf-8"), lang)]
    out = base + derived(base) + sensitive()
    for name in ("blind", "known"):
        mixed: dict[str, list[str]] = {}
        for line in (here / f"{name}.txt").read_text("utf-8").splitlines():
            if line and not line.startswith("#"):
                mixed.setdefault(line[:2], []).append(line[3:])
        out += [replace(c, split=name) for lang, lines in mixed.items() for c in parse("\n".join(lines), lang, f"{name}/")]
    if extra:
        # 客户自己的样本，文件名前两个字母是语言，例如 zh-客服.txt；全部算进两个集
        p = Path(extra)
        for f in sorted(p.glob("*.txt")) if p.is_dir() else [p]:
            if f.stem[:2] not in LANGS:
                raise ValueError(f"{f.name}：文件名要以 zh、ja 或 en 开头")
            out += parse(f.read_text("utf-8"), f.stem[:2], f.stem + "/")
    return out
