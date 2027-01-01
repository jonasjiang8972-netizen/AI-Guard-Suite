"""检测引擎：规则层在本地跑，模型层按配置逐级升级。无状态，不写任何原文。"""
import asyncio
import base64
import binascii
import re
from dataclasses import asdict, dataclass

import httpx

from . import guard, patterns, recognizers
from .normalize import languages, normalize, to_original

MAX_ITEM_CHARS = 200_000
_B64 = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")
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
            for m in _B64.finditer(norm):
                try:
                    decoded = base64.b64decode(m.group() + "=" * (-len(m.group()) % 4)).decode("utf-8")
                except (binascii.Error, ValueError, UnicodeDecodeError):
                    continue
                for f in self._patterns(normalize(decoded)[0], sets)[:1]:
                    if f.score >= STRONG:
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
        return found, languages(norm)

    async def _model(self, text: str, external: bool) -> tuple[list[Finding], str]:
        """第二层每条都跑；判为可疑，或来自外部的长文本，再交第三层裁判。第三层的结论覆盖第二层。"""
        verdict, tier = None, ""
        for i, g in enumerate(self.guards[:2]):
            if i == 1 and verdict[0] == "Safe" and not (external and len(text) > 2000):
                break
            try:
                verdict, tier = await g.judge(self.http, text), g.name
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

    async def detect(self, items: list[dict], detectors: list[str], keywords: list[str]) -> dict:
        wanted = set(detectors)
        out, status = [], "ok"
        for item in items:
            text = item["text"]
            if len(text) > MAX_ITEM_CHARS:
                out.append({"id": item["id"], "findings": [], "languages": []})
                status = "too_large"
                continue
            findings, langs = self.rules(text, wanted, keywords)
            out.append({"id": item["id"], "findings": findings, "languages": langs})
        if self.guards and wanted & {"injection", "indirect"}:
            todo = [(o, i["text"]) for o, i in zip(out, items, strict=True) if len(i["text"]) >= 4]
            results = await asyncio.gather(*(self._model(t, "indirect" in wanted) for _, t in todo))
            for (o, _), (found, st) in zip(todo, results, strict=True):
                o["findings"] += found
                if st != "ok" and status == "ok":
                    status = st
        for o in out:
            o["findings"] = [f.dict() for f in o["findings"]]
        return {"items": out, "status": status}
