"""数据库迁移（运维说明 4）。

    python -m aigs.control.migrate            # 升级到最新版本，全部租户
    python -m aigs.control.migrate --status   # 只看现在是哪个版本
    python -m aigs.control.migrate --copy-from sqlite:////data/control.db [--tenant 编号]   # 把旧的 SQLite 数据搬进空的 PostgreSQL

生产环境把迁移作为单独一步，用有建表权限的账号执行；控制面平时用的账号只要读写权限。
"""
import argparse
import os
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text

HERE = Path(__file__).parent / "migrations"


class SchemaBehind(RuntimeError):
    pass


def _config(conn=None, schema: str | None = None) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(HERE))
    cfg.attributes.update(connection=conn, schema=schema)
    return cfg


def head() -> str:
    return ScriptDirectory.from_config(_config()).get_current_head()


def current(conn, schema: str | None = None) -> str:
    return MigrationContext.configure(conn, opts={"version_table": "schema_version", "version_table_schema": schema}).get_current_revision() or ""


def upgrade(store) -> tuple[str, str]:
    """升级一个租户的库。返回（原版本, 新版本）。多个进程同时执行时排队，不会重复建表。"""
    from . import db
    with store.engine.begin() as c:
        if store.pg:
            c.execute(text("select pg_advisory_xact_lock(:k)"), {"k": store.lock_key})
            if store.schema:
                c.execute(text(f'create schema if not exists "{store.schema}"'))
        before = current(c, store.schema)
        cfg = _config(c, store.schema)
        if not before and inspect(c).has_table("rules", schema=store.schema):
            # 第六批及以前没有版本记录：把缺的表补齐，认作基线
            baseline = ScriptDirectory.from_config(cfg).get_base()
            known = set(BASELINE)
            db.md.create_all(c, tables=[t for t in db.md.sorted_tables if t.name in known], checkfirst=True)
            command.stamp(cfg, baseline)
        command.upgrade(cfg, "head")
        if store.pg and (role := os.environ.get("AIGS_DB_APP_ROLE", "")):
            # 控制面平时用的账号：只能读写这个租户的表，不能建表、改表
            q, where = c.dialect.identifier_preparer.quote, store.schema or "public"
            for sql in ("usage on schema {s}", "select, insert, update, delete on all tables in schema {s}", "usage, select on all sequences in schema {s}", "execute on all functions in schema {s}"):
                c.execute(text(f"grant {sql.format(s=q(where))} to {q(role)}"))
        return before, current(c, store.schema)


def ensure(store, auto: bool):
    """启动时检查。不自动升级的环境里，版本不对就拒绝启动，不能带着旧表结构跑。"""
    with store.engine.connect() as c:
        now, want = current(c, store.schema), head()
    if now == want:
        return
    if not auto:
        raise SchemaBehind(f"数据库版本是 {now or '空'}，程序需要 {want}。请先执行 python -m aigs.control.migrate")
    upgrade(store)


def copy(source_url: str, store) -> int:
    """整库搬迁。目标必须是空的；搬完逐表核对行数，再校验审计链。"""
    from sqlalchemy import create_engine, func, insert, select

    from . import db
    src = create_engine(source_url)
    total = 0
    with src.connect() as a, store.engine.begin() as b:
        if current(a) != head():
            raise SystemExit("源库不是最新版本，请先用新版本的程序打开一次，或对它执行迁移")
        if b.execute(select(func.count()).select_from(db.events)).scalar():
            raise SystemExit("目标库里已经有数据，停止搬迁")
        if store.pg:
            b.execute(text(f"select {store._fn('aigs_extend_events')}(:n)"), {"n": a.execute(select(func.max(db.events.c.seq))).scalar() or 0})
        for t in db.md.sorted_tables:
            b.execute(t.delete())
            rows = a.execution_options(stream_results=True).execute(select(t))
            n = 0
            while part := rows.fetchmany(1000):
                b.execute(insert(t), [dict(r._mapping) for r in part])
                n += len(part)
            if n != b.execute(select(func.count()).select_from(t)).scalar():
                raise SystemExit(f"{t.name} 的行数对不上，已撤销全部改动")
            total += n
        if store.pg:
            for t, col in ((db.events, "seq"), (db.activations, "n"), (db.rule_hits, "n")):
                # 自增序号要接着旧数据往下走
                name = f'"{store.schema}".{t.name}' if store.schema else t.name
                b.execute(text(f"select setval(pg_get_serial_sequence('{name}', '{col}'), coalesce((select max({col}) from {name}), 1))"))
        check = store.verify_chain(b)
        if not check["ok"]:
            raise SystemExit(f"搬迁后审计链校验不通过（第 {check['broken_at']} 条），已撤销全部改动。请确认 AIGS_HASH_KEY 和原来一致")
    return total


# 基线（0001）里有的表
BASELINE = (
    "apps agents servers rules rule_versions activations samples reports shadow_counts shadow_records changes events rule_hits alerts confirmations discovered connectors credentials "
    "secrets revocations users activity sources usage_hours sts_keys im_channels notify_routes channel_state bindings approvals deliveries domains settings people role_assignments "
    "unmask_grants originals heartbeats kv").split()


def main(argv=None) -> int:
    from ..settings import Settings
    from . import tenants
    from .db import Store
    p = argparse.ArgumentParser(prog="python -m aigs.control.migrate", description="数据库迁移")
    p.add_argument("--status", action="store_true")
    p.add_argument("--copy-from", default="")
    p.add_argument("--tenant", default=tenants.MAIN)
    a = p.parse_args(argv)
    s = Settings()
    main_store = Store(s, check=False)
    if a.copy_from:
        store = main_store if a.tenant == tenants.MAIN else Store(s, a.tenant, check=False)
        upgrade(store)
        print(f"租户 {a.tenant}：搬了 {copy(a.copy_from, store)} 行，审计链校验通过")
        return 0
    todo = [main_store]
    for store in todo:
        if a.status:
            with store.engine.connect() as c:
                print(f"租户 {store.tenant}：{current(c, store.schema) or '空'}（最新 {head()}）")
        else:
            before, after = upgrade(store)
            print(f"租户 {store.tenant}：{before or '空'} → {after}")
        if store is main_store:
            todo += [Store(s, t, check=False) for t in tenants.ids(store)]
    return 0


if __name__ == "__main__":
    sys.exit(main())
