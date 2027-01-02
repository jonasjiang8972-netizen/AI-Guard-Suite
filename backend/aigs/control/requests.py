"""规则以外、也要走流程审批的事：上线阶段、临时放行、服务商临时访问、DLP 配置。

和规则变更共用一张审批单、同一套 IM 推送和时限。每一种登记一个 Handler，批下来做什么、驳回做什么由它决定。
"""
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import insert, select, update
from sqlalchemy.engine import Connection

from ..common import now_iso
from . import db, notify, service
from .service import Problem


@dataclass(frozen=True)
class Handler:
    label: str
    approved: Callable  # (store, c, ch, actor)
    refused: Callable = lambda *a: None  # (store, c, ch, actor, why)


HANDLERS: dict[str, Handler] = {}


def submit(store, c: Connection, kind: str, target: str, title: str, facts: list[list[str]], payload: dict, actor: dict, reason: str, banned: set[str] = frozenset()) -> str:
    """banned：除了提交人，还有谁不能批（例如提出申诉的人）。"""
    t = db.changes
    if kind in ("stage", "dlp", "score", "files") and c.execute(select(t.c.id).where(t.c.kind == kind, t.c.status == "pending")).first():
        raise Problem(409, f"已经有一张“{HANDLERS[kind].label}”在等审批，处理完再提交")
    cid = uuid.uuid4().hex[:12]
    no = sorted({actor["id"], *banned} - {""})
    c.execute(insert(t).values(id=cid, rule_id=target[:64], status="pending", author=actor["id"], author_name=actor["name"], reason=reason, created_at=now_iso(), kind=kind, title=title[:200],
                               payload={**payload, "facts": facts, "banned": no}))
    service.admin_event(store, c, actor, f"{kind}.submit", target, f"提交审批：{title}。{reason}", change_id=cid)
    notify.start(store, c, cid, target, [["发起人", actor["name"]], *facts, ["理由", reason]], set(no), HANDLERS[kind].label)
    return cid


def decide(store, c: Connection, ch, approve: bool, actor: dict, comment: str, **via):
    if actor["id"] in ch.payload["banned"]:
        raise Problem(403, "提交人和当事人不能审批这张单")
    who = service.chain(c, ch.id)
    if who is not None and actor["id"] not in who:
        raise Problem(403, "这张审批单走 IM 审批，只有审批链上的人能处理")
    status, h = "approved" if approve else "rejected", HANDLERS[ch.kind]
    c.execute(update(db.changes).where(db.changes.c.id == ch.id).values(status=status, decided_by=actor["id"], decided_name=actor["name"], decided_at=now_iso(), comment=comment))
    if approve:
        h.approved(store, c, ch, actor)
    else:
        h.refused(store, c, ch, actor, comment)
    store.bump(c)
    service.admin_event(store, c, actor, f"change.{status}", ch.rule_id, f"{ch.title}：{'通过' if approve else '驳回'}。{comment}", change_id=ch.id, **via)


def row(c: Connection, ch) -> dict:
    """审批页上显示的内容。"""
    return {**{k: v for k, v in ch._mapping.items() if k != "payload"}, "rule_name": ch.title, "kind_label": HANDLERS[ch.kind].label, "facts": ch.payload["facts"], "banned": ch.payload["banned"]}
