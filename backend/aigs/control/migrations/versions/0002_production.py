"""生产化：租户、权限变更的二次确认、每日汇总、后台任务租约，以及审计表的索引"""
import sqlalchemy as sa
from alembic import op

from aigs.control.db import Str

revision = '0002'
down_revision = '0001'


def upgrade():
    op.create_table('access_requests',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('kind', Str(12), nullable=True),
    sa.Column('payload', sa.JSON(), nullable=False),
    sa.Column('summary', sa.Text(), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('status', Str(12), nullable=True),
    sa.Column('target', Str(128), nullable=True),
    sa.Column('requested_by', Str(128), nullable=True),
    sa.Column('requested_name', Str(128), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.Column('decided_by', Str(128), nullable=True),
    sa.Column('decided_name', Str(128), nullable=True),
    sa.Column('decided_at', Str(32), nullable=True),
    sa.Column('comment', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('access_requests', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_access_requests_status'), ['status'], unique=False)

    op.create_table('event_daily',
    sa.Column('day', Str(10), nullable=False),
    sa.Column('checkpoint', Str(4), nullable=False),
    sa.Column('decision', Str(16), nullable=False),
    sa.Column('effect', Str(16), nullable=False),
    sa.Column('app_id', Str(64), nullable=False),
    sa.Column('agent_id', Str(128), nullable=False),
    sa.Column('server', Str(64), nullable=False),
    sa.Column('calls', sa.Integer(), nullable=True),
    sa.Column('last_ts', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('day', 'checkpoint', 'decision', 'effect', 'app_id', 'agent_id', 'server')
    )
    op.create_table('leases',
    sa.Column('name', Str(40), nullable=False),
    sa.Column('node', Str(32), nullable=True),
    sa.Column('until', sa.Float(), nullable=True),
    sa.PrimaryKeyConstraint('name')
    )
    op.create_table('tenants',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.Column('updated_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('user_daily',
    sa.Column('day', Str(10), nullable=False),
    sa.Column('user_id', Str(128), nullable=False),
    sa.Column('agent_id', Str(128), nullable=False),
    sa.Column('user_name', Str(128), nullable=True),
    sa.Column('calls', sa.Integer(), nullable=True),
    sa.Column('last_ts', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('day', 'user_id', 'agent_id')
    )
    with op.batch_alter_table('events', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_events_event_type'))
        batch_op.drop_index(batch_op.f('ix_events_filter'))
        batch_op.create_index('ix_events_agent_id_seq', ['agent_id', 'seq'], unique=False)
        batch_op.create_index('ix_events_app_id_seq', ['app_id', 'seq'], unique=False)
        batch_op.create_index('ix_events_event_type_seq', ['event_type', 'seq'], unique=False)
        batch_op.create_index('ix_events_rule_id_seq', ['rule_id', 'seq'], unique=False)
        batch_op.create_index('ix_events_server_seq', ['server', 'seq'], unique=False)
        batch_op.create_index('ix_events_tool_seq', ['tool', 'seq'], unique=False)
        batch_op.create_index('ix_events_user_id_seq', ['user_id', 'seq'], unique=False)

    # 每日汇总从已有的审计记录补算
    # 要用 Table 而不是 sa.table：后者不会换成当前租户的模式
    def table(name, *names):
        return sa.Table(name, sa.MetaData(), *(sa.Column(n, sa.String) for n in names))
    e = table("events", *("ts", "event_type", "checkpoint", "decision", "effect", "app_id", "agent_id", "server", "user_id"))
    day, blank = sa.func.substr(e.c.ts, 1, 10), lambda c: sa.func.coalesce(c, "")
    keys = [day, *(blank(e.c[k]) for k in ("checkpoint", "decision", "effect", "app_id", "agent_id", "server"))]
    names = ["day", "checkpoint", "decision", "effect", "app_id", "agent_id", "server", "calls", "last_ts"]
    sub = sa.select(*(k.label(n) for k, n in zip(keys, names, strict=False)), e.c.ts.label("ts")).where(e.c.event_type == "checkpoint").subquery()
    op.execute(sa.insert(table("event_daily", *names)).from_select(
        names, sa.select(*(sub.c[n] for n in names[:7]), sa.func.count(), sa.func.max(sub.c.ts)).group_by(*(sub.c[n] for n in names[:7]))))
    names = ["day", "user_id", "agent_id", "user_name", "calls", "last_ts"]
    sub = sa.select(day.label("day"), e.c.user_id, e.c.agent_id, sa.case((e.c.checkpoint == "C2", 1), else_=0).label("n"), e.c.ts.label("ts")).where(
        e.c.event_type == "checkpoint", e.c.user_id != "", e.c.agent_id != "").subquery()
    op.execute(sa.insert(table("user_daily", *names)).from_select(
        names, sa.select(sub.c.day, sub.c.user_id, sub.c.agent_id, sa.literal_column("''"), sa.func.sum(sub.c.n), sa.func.max(sub.c.ts)).group_by(sub.c.day, sub.c.user_id, sub.c.agent_id)))


def downgrade():
    with op.batch_alter_table('events', schema=None) as batch_op:
        batch_op.drop_index('ix_events_user_id_seq')
        batch_op.drop_index('ix_events_tool_seq')
        batch_op.drop_index('ix_events_server_seq')
        batch_op.drop_index('ix_events_rule_id_seq')
        batch_op.drop_index('ix_events_event_type_seq')
        batch_op.drop_index('ix_events_app_id_seq')
        batch_op.drop_index('ix_events_agent_id_seq')
        batch_op.create_index(batch_op.f('ix_events_filter'), ['app_id', 'agent_id', 'ts'], unique=False)
        batch_op.create_index(batch_op.f('ix_events_event_type'), ['event_type'], unique=False)

    op.drop_table('user_daily')
    op.drop_table('tenants')
    op.drop_table('leases')
    op.drop_table('event_daily')
    with op.batch_alter_table('access_requests', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_access_requests_status'))

    op.drop_table('access_requests')
