"""影子运行：新规则和生效中的规则并行判断，只记"如果生效会怎样"，不影响请求（架构 §21）。

复用主链路已有的检测结果，不额外调用检测引擎。超出时延预算的部分跳过并计数。
"""
import copy
import time
import uuid

from ..common import now_iso
from ..policy.evaluate import Ctx, apply_content, evaluate_grants, mode_of, scope_matches
from ..policy.models import Rule

BUDGET_S = 0.005
MAX_RECORDS = 500  # 每次上报前最多攒多少条明细，超出的只计数


class Shadow:
    def __init__(self, rt):
        self.rt = rt
        self.counts: dict[tuple, dict] = {}
        self.records: list[dict] = []

    def rules(self, kind: str, checkpoint: str = "") -> list[Rule]:
        return [r for r in self.rt.policy.shadow if r.kind == kind and (not checkpoint or r.checkpoint == checkpoint)]

    def covers(self, r: Rule, ctx: Ctx, checkpoint: str = "", roles: bool = True) -> bool:
        """新版本或它的生效版本管得到这个请求。只看新版本的范围，会漏掉"缩小范围后不再拦"的请求。"""
        live = next((x for x in self.rt.policy.rules if x.id == r.id), None)
        return any(x and (not checkpoint or x.checkpoint == checkpoint) and scope_matches(x.scope, ctx, roles) for x in (r, live))

    def note(self, rule: Rule, ctx: Ctx, trace: str, hit: bool, would: str, live: str, detail: str = "", skipped: bool = False):
        """would 和 live 取 stop、confirm、pass。"""
        key = (rule.id, rule.version, now_iso()[:10], ctx.app)
        n = self.counts.setdefault(key, dict.fromkeys(("evaluated", "hits", "stop", "confirm", "new_stop", "new_pass", "skipped"), 0))
        if skipped:
            n["skipped"] += 1
            return
        n["evaluated"] += 1
        n["hits"] += hit
        if would != "pass":
            n[would] += 1
        change = "new_stop" if would != "pass" and live == "pass" else "new_pass" if would == "pass" and live != "pass" else ""
        if change:
            n[change] += 1
        if (hit or change) and len(self.records) < MAX_RECORDS:
            self.records.append({"rule_id": rule.id, "version": rule.version, "ts": now_iso(), "trace_id": trace, "app_id": ctx.app, "agent_id": ctx.agent,
                                 "tool": f"{ctx.server}/{ctx.tool}" if ctx.tool else ctx.server, "would": would, "live": live, "change": change, "detail": detail[:200]})

    def content(self, checkpoint: str, ctx: Ctx, trace: str, texts: list[str], items: list[dict], live_hits: list[dict]):
        t0 = time.perf_counter()
        for r in self.rules("content"):
            if not self.covers(r, ctx, checkpoint):
                continue
            if time.perf_counter() - t0 > BUDGET_S:
                self.note(r, ctx, trace, False, "pass", "pass", skipped=True)
                continue
            self.judge(r, ctx, trace, apply_content([r], checkpoint, ctx, texts, items).hits if r.enabled else [], live_hits)

    def judge(self, r: Rule, ctx: Ctx, trace: str, hits: list[dict], live_hits: list[dict]):
        """内容类规则：和同一条规则的生效版本比；别的规则已经拦下的，不算它新增的拦截。"""
        would = "stop" if any(h["enforced"] for h in hits) else "pass"
        same = any(h["enforced"] and h["rule_id"] == r.id for h in live_hits)
        other = any(h["enforced"] and h["rule_id"] != r.id for h in live_hits)
        live = "stop" if same or (would == "stop" and other) else "pass"
        detail = "、".join(sorted({x for h in hits for x in h["labels"] or ["命中关键词"]})) or ("新版本不再拦这个请求" if same else "")
        self.note(r, ctx, trace, bool(hits), would, live, detail)

    def grants(self, ctx: Ctx, trace: str, args: dict, live: str):
        t0 = time.perf_counter()
        for r in self.rules("tool_grant"):
            if not self.covers(r, ctx, roles=False):
                continue
            if time.perf_counter() - t0 > BUDGET_S:
                self.note(r, ctx, trace, False, "pass", "pass", skipped=True)
                continue
            others = [x for x in self.rt.policy.rules if x.id != r.id]
            g = evaluate_grants([*others, r], ctx, args)
            deny = self.rt.policy.builtin.get("c2.default-deny")
            mode = mode_of(g.rule, ctx) if g.rule else mode_of(deny, ctx) if deny and deny.enabled else "observe" if deny else "block"
            would = {"allow": "pass", "confirm": "confirm", "deny": "stop"}[g.decision] if mode == "block" else "pass"
            self.note(r, ctx, trace, g.decision != "allow", would, live, g.reason)

    def builtin(self, ctx: Ctx, trace: str, hit_ids: dict[str, str], live_enforced: set[str]):
        for r in self.rules("builtin"):
            hit = r.enabled and r.id in hit_ids
            self.note(r, ctx, trace, hit, "stop" if hit and mode_of(r, ctx) == "block" else "pass", "stop" if r.id in live_enforced else "pass", hit_ids.get(r.id, ""))

    def drain(self) -> list[dict]:
        out = [{"id": uuid.uuid4().hex, "event_type": "shadow_counts", "rule_id": k[0], "version": k[1], "day": k[2], "app_id": k[3], **v} for k, v in self.counts.items()]
        out += [{"id": uuid.uuid4().hex, "event_type": "shadow_record", **r} for r in self.records]
        self.counts, self.records = {}, []
        return out


def observing(rule: Rule) -> Rule:
    return copy.copy(rule).model_copy(update={"mode": "observe", "overrides": []})
