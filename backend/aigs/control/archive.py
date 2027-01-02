"""审计归档（运维说明 8）：把超过在线保留期的记录写进压缩文件，校验无误后从库里删掉。

    python -m aigs.control.archive --out /archive              # 全部租户，归档 180 天以前的
    python -m aigs.control.archive --out /archive --days 365 --tenant main
    python -m aigs.control.archive --check /archive/main-….jsonl.gz

归档不会破坏审计链：文件里带着每条记录的哈希和整份文件的签名，库里记下最后一条的哈希，剩下的记录从它接着校验。
文件要放到写一次、不能改的存储上，并和数据库分开备份。
"""
import argparse
import gzip
import json
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import delete, func, select

from ..common import keyed_hash
from . import db, tenants
from .service import SYSTEM, admin_event

PART = 200_000


def check(path: Path, hash_key: str) -> dict:
    """核对一份归档：签名、条数、首尾哈希和中间每一环。"""
    head = json.loads(path.with_name(path.name + ".manifest.json").read_text("utf-8"))
    body = {k: v for k, v in head.items() if k != "signature"}
    if keyed_hash(hash_key, json.dumps(body, sort_keys=True)) != head["signature"]:
        raise ValueError("清单的签名不对，文件被改过，或 AIGS_HASH_KEY 不一致")
    prev, n = head["prev_hash"], 0
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["prev_hash"] != prev or keyed_hash(hash_key, prev + r["payload"]) != r["hash"]:
                raise ValueError(f"第 {n + 1} 条对不上")
            prev, n = r["hash"], n + 1
    if n != head["count"] or prev != head["last_hash"]:
        raise ValueError("条数或末尾对不上，文件不完整")
    return head


def _trim(store, c, last: int, prev: str):
    """归档走的那部分，校验记录也去掉；切在一段中间时，剩下的半段按新的起点重新记。"""
    t, keep = db.chain_marks, next((m for m in store.marks(c) if m["seq"] > last), None)
    c.execute(delete(t).where(t.c.seq <= last))
    if keep and keep["start"] < last:
        n = c.execute(select(func.count()).select_from(db.events).where(db.events.c.seq > last, db.events.c.seq <= keep["seq"])).scalar()
        store.put_mark(c, {**keep, "start": last, "start_hash": prev, "n": n})


def run(store, days: int, out: Path, part: int = PART) -> list[dict]:
    """返回这次写出的清单。每份写完、校验过，才从库里删。"""
    out.mkdir(parents=True, exist_ok=True)
    e, done = db.events, []
    cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat()
    while store.lease("chain", 600):
        with store.read() as c:
            # 网关断网后补传的记录时间会比前后的早，所以按序号取“第一条还不到期的”之前的全部
            stop = c.execute(select(func.min(e.c.seq)).where(e.c.ts >= cutoff)).scalar()
            cond = [e.c.seq < stop] if stop is not None else []
            first = c.execute(select(func.min(e.c.seq)).where(*cond)).scalar()
            if first is None:
                break
            if store.settings.siem_url and (sent := int(store.get_kv(c, "siem_cursor", "0"))) < (c.execute(select(func.max(e.c.seq)).where(*cond)).scalar() or 0):
                cond.append(e.c.seq <= sent)  # 还没转发给 SIEM 的先留着
                if sent < first:
                    break
            anchor, name = store.get_kv(c, "chain_anchor"), f"{store.tenant}-{first:012d}-{uuid.uuid4().hex[:6]}.jsonl.gz"
            path, n, prev, last, span = out / name, 0, anchor, 0, [None, None]
            with gzip.open(path, "wt", encoding="utf-8") as f:
                while n < part:
                    rows = c.execute(select(e.c.seq, e.c.ts, e.c.payload, e.c.prev_hash, e.c.hash).where(*cond, e.c.seq > last).order_by(e.c.seq).limit(min(5000, part - n))).all()
                    if not rows:
                        break
                    for r in rows:
                        f.write(json.dumps({"seq": r.seq, "payload": r.payload, "prev_hash": r.prev_hash, "hash": r.hash}, ensure_ascii=False) + "\n")
                        prev, last, n = r.hash, r.seq, n + 1
                        span = [min(span[0] or r.ts, r.ts), max(span[1] or r.ts, r.ts)]
        os.chmod(path, 0o400)
        head = {"tenant": store.tenant, "file": name, "count": n, "first_seq": first, "last_seq": last, "from": span[0], "to": span[1], "prev_hash": anchor, "last_hash": prev, "created_at": datetime.now(UTC).isoformat()}
        manifest = path.with_name(name + ".manifest.json")
        manifest.write_text(json.dumps({**head, "signature": keyed_hash(store.hash_key, json.dumps(head, sort_keys=True))}, ensure_ascii=False, indent=2), "utf-8")
        check(path, store.hash_key)  # 校验不过就抛错，库里的记录原样保留
        with store.write() as c:
            if store.get_kv(c, "chain_anchor") != anchor:
                raise RuntimeError("归档期间审计链的起点变了，停止")
            gone = c.execute(delete(e).where(e.c.seq <= last)).rowcount
            if gone != n:
                raise RuntimeError(f"要删 {n} 条，实际是 {gone} 条，已撤销")
            _trim(store, c, last, prev)
            store.set_kv(c, "chain_anchor", prev)
            store.drop_empty(c, last)
            store.set_kv(c, "chain_count", str(int(store.get_kv(c, "chain_count", "0")) - n))
            c.execute(delete(db.rule_hits).where(db.rule_hits.c.ts < cutoff))
            admin_event(store, c, SYSTEM, "audit.archive", name, f"归档 {n} 条（{span[0][:10]} 到 {span[1][:10]}）并从在线库删除")
        done.append(head)
    return done


def main(argv=None) -> int:
    from ..settings import Settings, tenant_key
    os.environ.setdefault("AIGS_DB_STATEMENT_SECONDS", "0")  # 一次读写几十万行，不受页面查询的时限
    p = argparse.ArgumentParser(prog="python -m aigs.control.archive", description="审计归档")
    p.add_argument("--out", type=Path)
    p.add_argument("--days", type=int, default=180)
    p.add_argument("--tenant", default="")
    p.add_argument("--check", type=Path)
    a = p.parse_args(argv)
    s = Settings()
    if a.check:
        tenant = json.loads(a.check.with_name(a.check.name + ".manifest.json").read_text("utf-8"))["tenant"]
        head = check(a.check, tenant_key(s.hash_key, tenant))
        print(f"完整：{head['count']} 条，{head['from']} 到 {head['to']}")
        return 0
    if not a.out:
        p.error("要用 --out 指定归档目录")
    if a.days < 30:
        p.error("在线至少保留 30 天")
    first = db.Store(s)
    for name in [a.tenant] if a.tenant else [tenants.MAIN, *tenants.ids(first)]:
        store = first if name == tenants.MAIN else db.Store(s, name)
        made = run(store, a.days, a.out)
        print(f"租户 {name}：" + (f"{len(made)} 份，共 {sum(h['count'] for h in made)} 条" if made else "没有到期的记录"))
        store.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
