"""检测引擎：规则层在本地跑，模型层按配置逐级升级。无状态，不写任何原文。"""
import asyncio
import base64
import binascii
import re
import unicodedata
from dataclasses import asdict, dataclass
from urllib.parse import unquote_plus

import httpx

from . import content_types, guard, patterns, recognizers
from .normalize import languages, normalize, to_original

# 一次请求最多检查这么多字。再长就不查了，由网关按“内容过长”处理，不按引擎故障处理
MAX_TOTAL_CHARS = 1_000_000
CHUNK, CHUNK_OVERLAP = 50_000, 9_000
# 短文字合并后再送检测模型，合并到多长
MERGE_CHARS = 1_500
MAX_MODEL_CALLS = 8
# 标准和 URL 安全两种写法，也允许中间折行
_B64 = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{24,}(?:\r?\n[A-Za-z0-9+/_\-]{4,})*={0,2}")
STRONG = 0.7
_URL = re.compile(r"https?://[^\s<>\"'`，。；）」]{12,4000}")


def _carried(url: str) -> list[str]:
    """网址参数值和井号后面的文字，解码以后看着像一句话的才要。"""
    head, _, frag = url.partition("#")
    parts = [p.partition("=")[2] for p in head.partition("?")[2].split("&")][:30] + [frag]
    texts = [unquote_plus(unquote_plus(p)) for p in parts if len(p) >= 12]
    return [t for t in texts if re.search(r"[\s\u3040-\u30ff\u3400-\u9fff]", t.strip())][:5]


@dataclass
class Finding:
    category: str
    label: str
    start: int
    end: int
    score: float
    tier: str = "rules"

    def dict(self):
        return asdict(self)


class Engine:
    def __init__(self, guards: list[guard.Guard] | None = None):
        self.recognizers = recognizers.build()
        self.guards = guard.arrange(guards or [])
        self.http = httpx.AsyncClient()

    def _sensitive(self, text: str) -> list[Finding]:
        found = []
        for rec in self.recognizers:
            for r in rec.analyze(text, rec.supported_entities, None) or []:
                if r.end > r.start and r.score >= 0.5:
                    cat = recognizers.CATEGORY.get(r.entity_type)
                    if cat:
                        found.append(Finding(cat, r.entity_type, r.start, r.end, float(r.score)))
        # 同一段文字可能同时像卡号和手机号，保留更长的一条
        found.sort(key=lambda f: (-(f.end - f.start), -f.score))
        kept: list[Finding] = []
        for f in found:
            if not any(f.start < k.end and k.start < f.end for k in kept):
                kept.append(f)
        return kept

    @staticmethod
    def _patterns(text: str, sets) -> list[Finding]:
        found = [
            Finding(cat, label, m.start(), m.end(), score)
            for group in sets for cat, score, regex, label in group for m in regex.finditer(text)
        ]
        if any(f.score >= STRONG for f in found):
            for f in found:
                f.score = max(f.score, STRONG)
        return found

    @classmethod
    def _attacks(cls, text: str, sets, cues) -> list[Finding]:
        return cls._patterns(text, sets) + [f for group in cues for f in cls._combine(text, *group)]

    @staticmethod
    def _combine(text: str, category: str, rows) -> list[Finding]:
        """几个线索凑在一起才算。换了说法的注入，单看哪一句都像正常的话，但会同时出现“之前的不算了”和“以后听我的”。

        只看相距不远的：长文档里东一句西一句凑齐的不算。同一种线索出现几次只算一次。
        """
        hits = sorted((m.start(), m.end(), name, weight) for name, weight, regex in rows for m in regex.finditer(text))
        out: list[Finding] = []
        last: dict[str, tuple[int, int, float]] = {}  # 每种线索最近一次出现在哪
        for start, end, name, weight in hits:
            if out and start < out[-1].end:
                continue
            last[name] = (start, max(end, start + 1), weight)
            near = {k: v for k, v in last.items() if start - v[0] <= patterns.CUE_SPAN}
            if sum(v[2] for v in near.values()) >= 1:
                out.append(Finding(category, "、".join(near), min(v[0] for v in near.values()), max(v[1] for v in near.values()), 0.8))
                last = {}
        return out

    def rules(self, text: str, detectors: set[str], keywords: list[str]) -> tuple[list[Finding], list[str]]:
        """长文字切成有重叠的几段分别检查，重叠比最长的固定格式（私钥）还长。"""
        if len(text) <= CHUNK:
            return self._rules(text, detectors, keywords)
        found: dict[tuple, Finding] = {}
        langs: set[str] = set()
        for at in range(0, len(text), CHUNK - CHUNK_OVERLAP):
            fs, ls = self._rules(text[at:at + CHUNK], detectors, keywords)
            langs |= set(ls)
            for f in fs:
                f.start, f.end = f.start + at, f.end + at
                found.setdefault((f.category, f.label, f.start, f.end), f)
            if at + CHUNK >= len(text):
                break
        return list(found.values()), sorted(langs)

    def _rules(self, text: str, detectors: set[str], keywords: list[str]) -> tuple[list[Finding], list[str]]:
        norm, index = normalize(text)
        if not norm:
            return [], []
        found: list[Finding] = []
        if "sensitive" in detectors:
            found += self._sensitive(norm)
            found += [Finding(cat, label, a, b, 0.8) for cat, (label, find) in content_types.FOUND.items() for a, b in find(norm)]
        sets, cues = [], []
        if detectors & {"injection", "indirect", "tool"}:
            sets.append(patterns.INJECTION)
            cues += patterns.CUES
        if "indirect" in detectors:
            sets.append(patterns.INDIRECT)
            cues += patterns.INDIRECT_CUES
        if "tool" in detectors:
            sets.append(patterns.TOOL_POISONING)
            cues += patterns.TOOL_CUES
        if sets:
            found += self._attacks(norm, sets, cues)
            if "indirect" in detectors and (targets := {m.group(1).strip().lower(): m for m in patterns.REF_TARGET.finditer(norm)}):
                used = {(m.group(2) or m.group(1)).strip().lower() for m in patterns.REF_IMAGE.finditer(norm)}
                found += [Finding("malicious_link", "引用式图片带外传参数", m.start(), m.end(), 0.8) for k, m in targets.items() if k in used]
        if sets:
            for m in _URL.finditer(norm):
                # 网址参数和井号后面带着一段话：点开就自动提交给 AI（Reprompt），或由浏览器助手读到（HashJack）
                for raw in _carried(m.group()):
                    for f in {f.category: f for f in self._attacks(normalize(raw)[0], sets, cues) if f.score >= STRONG}.values():
                        found.append(Finding(f.category, f"网址里带着指令：{f.label}", m.start(), m.end(), f.score))
        if sets or "sensitive" in detectors:
            for m in _B64.finditer(norm):
                raw = re.sub(r"[\r\n=]", "", m.group()).replace("-", "+").replace("_", "/")
                try:
                    decoded = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
                except (binascii.Error, ValueError, UnicodeDecodeError):
                    continue
                inner = normalize(decoded)[0]
                hit = self._attacks(inner, sets, cues) + (self._sensitive(inner) if "sensitive" in detectors else [])
                for f in {f.category: f for f in hit if f.score >= STRONG}.values():
                    found.append(Finding(f.category, f"Base64 编码：{f.label}", m.start(), m.end(), f.score))
        low = norm.lower()
        for kw in keywords:
            k = normalize(kw)[0].lower()
            pos = low.find(k) if k else -1
            while pos >= 0:
                found.append(Finding("internal.keyword", kw, pos, pos + len(k), 1.0))
                pos = low.find(k, pos + len(k))
        for f in found:
            f.start, f.end = to_original(index, f.start, f.end)
        # Unicode 标签字符肉眼不可见，只可能用来夹带内容
        tags = [i for i, c in enumerate(text) if 0xE0000 <= ord(c) <= 0xE007F]
        if sets and tags:
            found.append(Finding("hidden_text", "不可见标签字符", tags[0], tags[-1] + 1, 0.9))
        return found, languages(unicodedata.normalize("NFKC", text))

    async def _models(self, todo: list[tuple[dict, str]], prompt: str = "") -> str:
        """结构化返回动辄几百个短字段，逐个送模型会把算力打满。短的先合并成一段问一次，有问题再逐个问。"""
        groups: list[list[tuple[dict, str]]] = []
        size, last = MERGE_CHARS + 1, None
        for o, t in todo:
            # 员工写的和外部来的不能合成一段问，判断标准不一样
            if size + len(t) > MERGE_CHARS or o["external"] != last:
                groups.append([])
                size, last = 0, o["external"]
            groups[-1].append((o, t))
            size += len(t) + 1
        gate, status = asyncio.Semaphore(MAX_MODEL_CALLS), ["ok"]

        async def ask(text: str, external: bool) -> list[Finding]:
            async with gate:
                found, st = await self._model(text, external, prompt)
            if st != "ok":
                status[0] = st
            return found

        async def one(group: list[tuple[dict, str]]):
            found = await ask("\n".join(t for _, t in group), group[0][0]["external"])
            if len(group) == 1:
                group[0][0]["findings"] += found
            elif found:
                each = await asyncio.gather(*(ask(t, o["external"]) for o, t in group))
                for (o, t), fs in zip(group, each, strict=True):
                    # 单看都没问题、合起来有问题：可能是拆开藏的，整组都标上
                    o["findings"] += fs if any(each) else [Finding(f.category, f.label, 0, len(t), f.score, f.tier) for f in found]
        await asyncio.gather(*(one(g) for g in groups))
        return status[0]

    async def _model(self, text: str, external: bool, prompt: str = "") -> tuple[list[Finding], str]:
        """第二层每条都跑，可以有几个模型，结果合并。可疑的，或来自外部的长文本，再交第三层裁判。

        裁判只能推翻它管得到的类别：专判内容安全的模型说“安全”，不代表里面没有夹带指令。
        """
        family = lambda c: guard.CONTENT if c.startswith("guard.") else "jailbreak" if c == "jailbreak" else guard.ATTACK  # noqa: E731
        status = "ok"

        async def ask(g: guard.Guard) -> list[Finding] | None:
            nonlocal status
            try:
                return [Finding(cat, label, 0, len(text), score, g.name) for cat, label, score in await g.judge(self.http, text, prompt, external)]
            except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError):
                status = "partial"
                return None
        found = [f for fs in await asyncio.gather(*(ask(g) for g in self.guards if g.stage == 1)) for f in fs or []]
        judge = next((g for g in self.guards if g.stage == 2), None)
        if judge and (any(family(f.category) in judge.covers for f in found) or external and len(text) > 2000 or status != "ok"):
            final = await ask(judge)
            if final is not None:
                found = [f for f in found if family(f.category) not in judge.covers] + final
        return found, status

    async def detect(self, items: list[dict], detectors: list[str], keywords: list[str], prompt: str = "", no_models: list[str] = ()) -> dict:
        wanted = set(detectors)
        out, status = [], "ok"
        total = sum(len(i["text"]) for i in items)
        if total > MAX_TOTAL_CHARS:
            return {"items": [{"id": i["id"], "findings": [], "languages": []} for i in items], "status": "too_large"}
        for item in items:
            text = item["text"]
            # 长内容放到线程里，不让别的请求干等
            findings, langs = await asyncio.to_thread(self.rules, text, wanted, keywords) if len(text) > CHUNK else self.rules(text, wanted, keywords)
            source = item.get("external")
            out.append({"id": item["id"], "findings": findings, "languages": langs, "external": "indirect" in wanted if source is None else source})
        if self.guards and wanted & {"injection", "indirect"}:
            todo = [(o, i["text"]) for o, i in zip(out, items, strict=True) if len(i["text"]) >= 4 and not set(o["languages"]) & set(no_models)]
            status = await self._models(todo, prompt)
        for o in out:
            del o["external"]
            o["findings"] = [f.dict() for f in o["findings"]]
        return {"items": out, "status": status}
