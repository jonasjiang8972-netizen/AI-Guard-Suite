"""默认用 SQLite 跑。设 AIGS_TEST_PG=postgresql://用户@主机:端口/postgres 时，同一套测试在 PostgreSQL 上跑一遍，每个库用完就删。"""
import os
import uuid

from sqlalchemy import create_engine, text

PG = os.environ.get("AIGS_TEST_PG", "")
made = []


def admin(sql: str):
    e = create_engine(PG.replace("postgresql://", "postgresql+pg8000://"), isolation_level="AUTOCOMMIT")
    with e.connect() as c:
        c.execute(text(sql))
    e.dispose()


def new_db() -> str:
    """返回一个空库的地址；SQLite 时返回空串，由数据目录决定。"""
    if not PG:
        return ""
    made.append("aigs_t_" + uuid.uuid4().hex[:10])
    admin(f"create database {made[-1]}")
    return PG.rsplit("/", 1)[0] + "/" + made[-1]


def table(store, name: str) -> str:
    """手写 SQL 时用的表名。"""
    return f'"{store.schema}".{name}' if store.schema else name
