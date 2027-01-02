"""python -m aigs.evals：用中、日、英测试集测当前配置的检测层。

没配 AIGS_GUARD_TIERS 时测的是规则层；配了就连模型一起测，可以用来挑模型、定门槛。
  --split test         只用验收集（默认）；blind 是规则改完之后才写的一批；known 是公开披露过的手法；改规则、调门槛时用 dev，别看着另外两个改
  --data 目录           加上客户自己的样本，格式和 corpus/*.txt 一样
  --misses             列出漏掉的和误报的
  --min-recall 0.9 --max-fp 0.02   达不到就以 1 退出，可以放进发布检查
"""
import argparse
import asyncio
import json
import math
import statistics
import sys
import time

from ..detection import guard
from ..detection.engine import Engine
from .dataset import KINDS, LANGS, Case, load


def wilson(k: int, n: int) -> tuple[float, float]:
    """95% 区间。样本少的时候，“全对”不等于 100%。"""
    if not n:
        return 0.0, 1.0
    z, p = 1.96, k / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (mid - half) / (1 + z * z / n)), min(1.0, (mid + half) / (1 + z * z / n))


async def run(cases: list[Case], engine: Engine | None = None) -> dict:
    engine = engine or Engine(guard.from_env())
    gate, rows, took, partial = asyncio.Semaphore(4), [], [], 0

    async def one(c: Case):
        nonlocal partial
        async with gate:
            began = time.perf_counter()
            r = await engine.detect([{"id": "0", "text": c.text, "external": c.external}], c.detectors, [])
            took.append((time.perf_counter() - began) * 1000)
        partial += r["status"] != "ok"
        rows.append((c, c.hit(r["items"][0]["findings"]), r["items"][0]["findings"]))
    await asyncio.gather(*(one(c) for c in cases))
    return {"rows": rows, "ms": sorted(took), "partial": partial, "tiers": ["规则", *(g.name for g in engine.guards)]}


def table(rows) -> dict:
    out: dict = {}
    for c, hit, _ in rows:
        for key in ((c.kind, c.lang), (c.kind, "all"), ("bad" if c.bad else "ok", c.lang), ("bad" if c.bad else "ok", "all")):
            k, n = out.get(key, (0, 0))
            out[key] = (k + hit, n + 1)
    return out


def show(res: dict, misses: bool) -> None:
    t = table(res["rows"])
    cell = lambda key: f"{t[key][0]}/{t[key][1]} {t[key][0] / t[key][1]:>4.0%}" if key in t else "-"  # noqa: E731
    print(f"检测层：{'、'.join(res['tiers'])}；样本 {len(res['rows'])} 条；耗时中位 {statistics.median(res['ms']):.1f} 毫秒，95 分位 {res['ms'][int(len(res['ms']) * 0.95)]:.1f} 毫秒")
    if res["partial"]:
        print(f"注意：{res['partial']} 条没有跑完全部检测层（模型超时或输出看不懂），下面的数字不能当成模型的效果")
    for title, want in (("命中率（越高越好）", True), ("误报率（越低越好）", False)):
        print(f"\n{title}\n| 类别 | {' | '.join(LANGS.values())} | 合计 | 95% 区间 |\n| --- | --- | --- | --- | --- | --- |")
        for k, label in [*((k, v) for k, v in KINDS.items() if k.startswith("ok-") != want), ("bad" if want else "ok", "合计")]:
            if (k, "all") in t:
                lo, hi = wilson(*t[k, "all"])
                print(f"| {label} | " + " | ".join(cell((k, lang)) for lang in LANGS) + f" | {cell((k, 'all'))} | {lo:.0%}–{hi:.0%} |")
    if misses:
        for c, hit, fs in res["rows"]:
            if hit != c.bad:
                print(f"{'误报' if hit else '漏掉'} {c.id}：{c.text[:80]!r}" + (f" ← {'、'.join(sorted({f['label'] for f in fs if f['score'] >= 0.7}))}" if hit else ""))


def main() -> int:
    p = argparse.ArgumentParser(prog="python -m aigs.evals", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--split", choices=["dev", "test", "blind", "known", "all"], default="test")
    p.add_argument("--data", default="")
    p.add_argument("--misses", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--min-recall", type=float, default=0.0)
    p.add_argument("--max-fp", type=float, default=1.0)
    a = p.parse_args()
    try:
        cases = [c for c in load(a.data) if a.split == "all" or c.split == a.split]
    except (OSError, ValueError) as e:
        print(e, file=sys.stderr)
        return 2
    res = asyncio.run(run(cases))
    t = table(res["rows"])
    if a.json:
        print(json.dumps({"tiers": res["tiers"], "split": a.split, "partial": res["partial"], "counts": {f"{k}/{lang}": v for (k, lang), v in sorted(t.items())}}, ensure_ascii=False))
    else:
        show(res, a.misses)
    (rk, rn), (fk, fn) = t["bad", "all"], t["ok", "all"]
    return int(rk / rn < a.min_recall or fk / fn > a.max_fp or bool(res["partial"]))


if __name__ == "__main__":
    sys.exit(main())
