"""检测引擎：规则层在本地跑，模型层按配置逐级升级。无状态，不写任何原文。"""
import asyncio
import base64
import binascii
import re
import unicodedata
from dataclasses import asdict, dataclass

import httpx

from . import guard, patterns, recognizers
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
        self.guards = guards or []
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
        sets = []
        if detectors & {"injection", "indirect", "tool"}:
            sets.append(patterns.INJECTION)
        if "indirect" in detectors:
            sets.append(patterns.INDIRECT)
        if "tool" in detectors:
            sets.append(patterns.TOOL_POISONING)
        if sets:
            found += self._patterns(norm, sets)
        if sets or "sensitive" in detectors:
            for m in _B64.finditer(norm):
                raw = re.sub(r"[\r\n=]", "", m.group()).replace("-", "+").replace("_", "/")
                try:
                    decoded = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
                except (binascii.Error, ValueError, UnicodeDecodeError):
                    continue
                inner = normalize(decoded)[0]
                hit = self._patterns(inner, sets) + (self._sensitive(inner) if "sensitive" in detectors else [])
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

    async def _models(self, todo: list[tuple[dict, str]], external: bool, prompt: str = "") -> str:
        """结构化返回动辄几百个短字段，逐个送模型会把算力打满。短的先合并成一段问一次，有问题再逐个问。"""
        groups: list[list[tuple[dict, str]]] = []
        size = MERGE_CHARS + 1
        for o, t in todo:
            if size + len(t) > MERGE_CHARS:
                groups.append([])
                size = 0
            groups[-1].append((o, t))
            size += len(t) + 1
        gate, status = asyncio.Semaphore(MAX_MODEL_CALLS), ["ok"]

        async def ask(text: str) -> list[Finding]:
            async with gate:
                found, st = await self._model(text, external, prompt)
            if st != "ok":
                status[0] = st
            return found

        async def one(group: list[tuple[dict, str]]):
            found = await ask("\n".join(t for _, t in group))
            if len(group) == 1:
                group[0][0]["findings"] += found
            elif found:
                each = await asyncio.gather(*(ask(t) for _, t in group))
                for (o, t), fs in zip(group, each, strict=True):
                    # 单看都没问题、合起来有问题：可能是拆开藏的，整组都标上
                    o["findings"] += fs if any(each) else [Finding(f.category, f.label, 0, len(t), f.score, f.tier) for f in found]
        await asyncio.gather(*(one(g) for g in groups))
        return status[0]

    async def _model(self, text: str, external: bool, prompt: str = "") -> tuple[list[Finding], str]:
        """第二层每条都跑；判为可疑，或来自外部的长文本，再交第三层裁判。第三层的结论覆盖第二层。"""
        verdict, tier = None, ""
        for i, g in enumerate(self.guards[:2]):
            if i == 1 and verdict[0] == "Safe" and not (external and len(text) > 2000):
                break
            try:
                verdict, tier = await g.judge(self.http, text, prompt), g.name
            except (httpx.HTTPError, ValueError, KeyError, IndexError):
                return self._verdict(verdict, tier, text), "partial"
        return self._verdict(verdict, tier, text), "ok"

    @staticmethod
    def _verdict(verdict, tier, text) -> list[Finding]:
        if not verdict or verdict[0] == "Safe":
            return []
        out = []
        for c in verdict[1] or ["Unspecified"]:
            cat = "jailbreak" if c == "Jailbreak" else "guard." + re.sub(r"[^a-z]+", "_", c.lower())
            out.append(Finding(cat, f"{verdict[0]}: {c}", 0, len(text), guard.SCORE[verdict[0]], tier))
        return out

    async def detect(self, items: list[dict], detectors: list[str], keywords: list[str], prompt: str = "") -> dict:
        wanted = set(detectors)
        out, status = [], "ok"
        total = sum(len(i["text"]) for i in items)
        if total > MAX_TOTAL_CHARS:
            return {"items": [{"id": i["id"], "findings": [], "languages": []} for i in items], "status": "too_large"}
        for item in items:
            text = item["text"]
            # 长内容放到线程里，不让别的请求干等
            findings, langs = await asyncio.to_thread(self.rules, text, wanted, keywords) if len(text) > CHUNK else self.rules(text, wanted, keywords)
            out.append({"id": item["id"], "findings": findings, "languages": langs})
        if self.guards and wanted & {"injection", "indirect"}:
            todo = [(o, i["text"]) for o, i in zip(out, items, strict=True) if len(i["text"]) >= 4]
            status = await self._models(todo, "indirect" in wanted, prompt)
        for o in out:
            o["findings"] = [f.dict() for f in o["findings"]]
        return {"items": out, "status": status}
