"""Alembic 环境。由 aigs.control.migrate 在代码里调用，连接和模式从外面传进来。"""
from alembic import context

from aigs.control.db import Str, md


def _render(kind, obj, autogen):
    if kind == "type" and isinstance(obj, Str):
        autogen.imports.add("from aigs.control.db import Str")
        return f"Str({obj.size})"
    return False


conn = context.config.attributes["connection"]
context.configure(connection=conn, target_metadata=md, render_item=_render, version_table="schema_version", version_table_schema=context.config.attributes.get("schema"), render_as_batch=conn.dialect.name == "sqlite")
with context.begin_transaction():
    context.run_migrations()
