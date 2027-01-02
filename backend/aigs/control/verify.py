"""把全部在线审计从头到尾校验一遍，可以开几个进程同时做。

平时不用：控制面每天自动校验新写的和三十分之一的旧记录。怀疑数据库被动过、或恢复了备份之后再用。
"""
import argparse
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from multiprocessing import get_context

from . import db, tenants


def _one(tenant: str, mark: dict) -> int | None:
    global _store
    if _store is None or _store.tenant != tenant:
        from ..settings import Settings
        _store = db.Store(Settings(), tenant)
    return _store.check_mark(mark)


_store = None


def full(store, jobs: int = 1) -> dict:
    """先校验新写的，补齐位置记录，再把每一段都重查一遍。"""
    out = store.verify_in_parts(again=0)
    if not out or not out["ok"]:
        return out
    with store.read() as c:
        marks = store.marks(c)
    with ProcessPoolExecutor(jobs, mp_context=get_context("spawn")) as pool:
        for bad in pool.map(_one, [store.tenant] * len(marks), marks):
            if bad is not None:
                out |= {"ok": False, "broken_at": bad}
                break
    return {**out, "again": sum(m["n"] for m in marks)}


def main(argv=None) -> int:
    from ..settings import Settings
    os.environ.setdefault("AIGS_DB_STATEMENT_SECONDS", "0")
    p = argparse.ArgumentParser(prog="python -m aigs.control.verify", description="审计全量校验")
    p.add_argument("--tenant", default="")
    p.add_argument("--jobs", type=int, default=2)
    a = p.parse_args(argv)
    first, wrong = db.Store(Settings()), 0
    for name in [a.tenant] if a.tenant else [tenants.MAIN, *tenants.ids(first)]:
        store = first if name == tenants.MAIN else db.Store(Settings(), name)
        began, out = time.time(), full(store, a.jobs)
        store.release()
        if not out:
            print(f"租户 {name}：正在归档或校验，请稍后再试")
            wrong = 2
            continue
        print(f"租户 {name}：" + (f"完整，{out['checked']} 条，用了 {time.time() - began:.0f} 秒" if out["ok"] else f"不完整，第 {out['broken_at']} 条附近被改动或删除过"))
        wrong = wrong or int(not out["ok"])
    return wrong


if __name__ == "__main__":
    sys.exit(main())
