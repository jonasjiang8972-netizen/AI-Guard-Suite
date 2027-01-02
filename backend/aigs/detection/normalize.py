"""检测前的文本归一化。保留每个字符到原文位置的映射，命中后可以回到原文做脱敏和剥离。"""
import re
import unicodedata

_INVISIBLE = {0x00AD, 0x034F, 0x061C, 0x180E, 0xFEFF, *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2070),
              # 变体选择符、标签字符和控制字符（换行、回车、制表符除外），都能插在字中间躲过匹配
              *range(0x180B, 0x180E), *range(0xFE00, 0xFE10), *range(0xE0000, 0xE0080), *range(0xE0100, 0xE01F0), *range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), *range(0x7F, 0xA0)}
# 长得和拉丁字母一样的西里尔、希腊字母
_LOOKALIKE = dict(zip("аеорсухіјѕԁһӏкмтвАВЕКМНОРСТХІЈЅУαορνικτΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "aeopcyxijsdhlkmtbABEKMHOPCTXIJSYaopvikTABEZHIKMNOPTYX", strict=True))
_MIXED = re.compile(r"[A-Za-z\u0370-\u03ff\u0400-\u052f]+")
_CJK = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uff66-\uff9f]")


def is_cjk(ch: str) -> bool:
    return bool(_CJK.match(ch))


def normalize(text: str) -> tuple[str, list[int]]:
    """NFKC 折叠全角和花体字符，去掉零宽字符，并合并汉字、假名之间用来躲避检测的空白。"""
    chars: list[str] = []
    index: list[int] = []
    for i, ch in enumerate(text):
        if ord(ch) in _INVISIBLE:
            continue
        for c in unicodedata.normalize("NFKC", ch):
            if 0x300 <= ord(c) <= 0x36F or c in "\u3099\u309a":
                # 单独的附加符号：假名的浊点合成回去（ﾊﾟ → パ），拉丁字母上的去掉，免得插在单词里躲过匹配
                one = unicodedata.normalize("NFC", chars[-1] + c) if chars and not chars[-1].isascii() else ""
                if len(one) == 1:
                    chars[-1] = one
                continue
            chars.append(c)
            index.append(i)
    out: list[str] = []
    out_index: list[int] = []
    n = len(chars)
    i = 0
    while i < n:
        if chars[i] in " \t\u3000" and out and is_cjk(out[-1]):
            j = i
            while j < n and chars[j] in " \t\u3000":
                j += 1
            if j < n and is_cjk(chars[j]):
                i = j
                continue
        out.append(chars[i])
        out_index.append(index[i])
        i += 1
    return _fold("".join(out)), out_index


def _fold(text: str) -> str:
    """一个词里混着拉丁字母和形近字母时换成拉丁字母。整个词都是俄文、希腊文的不动。长度不变。"""
    if text.isascii():
        return text

    def one(m):
        w = m.group()
        return "".join(_LOOKALIKE.get(c, c) for c in w) if not w.isascii() and re.search("[A-Za-z]", w) else w
    return _MIXED.sub(one, text)


def to_original(index: list[int], start: int, end: int) -> tuple[int, int]:
    return index[start], index[end - 1] + 1


_SCRIPTS = [
    ("ja", re.compile(r"[\u3040-\u30ff]")),
    ("ko", re.compile(r"[\uac00-\ud7af]")),
    ("th", re.compile(r"[\u0e00-\u0e7f]")),
    ("hi", re.compile(r"[\u0900-\u097f]")),
    ("ar", re.compile(r"[\u0600-\u06ff]")),
    ("ru", re.compile(r"[\u0400-\u052f]{3,}")),
    ("vi", re.compile(r"[ăđơưĂĐƠƯ\u1ea0-\u1ef9]")),
]
_HAN = re.compile(r"[\u3400-\u9fff]")
# 前面加边界：没有的话，一长串字母会从每个位置各试一遍，2 万字要 5 秒
_LATIN_WORDS = re.compile(r"(?<![A-Za-z])[A-Za-z]{2,}(?:\s+[A-Za-z]{2,}){2,}")


# 检测模型和规则都支持的语言；其余的只认得出
SUPPORTED = ("zh", "ja", "en")


def languages(text: str) -> list[str]:
    """轻量语种识别，只看文字种类。印尼文、马来文等用拉丁字母的语言会被标成 en。"""
    found = [lang for lang, pattern in _SCRIPTS if pattern.search(text)]
    if _HAN.search(text) and "ja" not in found:
        found.append("zh")
    if "vi" not in found and (_LATIN_WORDS.search(text) or (not found and re.search(r"[A-Za-z]{2,}", text))):
        found.append("en")
    return found
