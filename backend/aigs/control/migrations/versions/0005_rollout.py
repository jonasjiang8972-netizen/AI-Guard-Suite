"""规则以外的流程审批、误拦申诉、临时放行、服务商临时访问"""
import sqlalchemy as sa
from alembic import context, op

from aigs.control.db import Str

revision = '0005'
down_revision = '0004'


def _schema():
    """建表会自动放进租户自己的模式，改表不会，要写明。"""
    return context.config.attributes.get("schema") if op.get_bind().dialect.name == "postgresql" else None


def upgrade():
    for c in (sa.Column('kind', Str(12), nullable=True), sa.Column('title', Str(200), nullable=True), sa.Column('payload', sa.JSON(), nullable=True)):
        op.add_column('changes', c, schema=_schema())
    op.create_table('appeals',
    sa.Column('id', Str(32), nullable=False),
    *(sa.Column(k, Str(n), nullable=True) for k, n in (('status', 12), ('event_id', 64), ('trace_id', 64), ('app_id', 64), ('agent_id', 128), ('server', 64), ('checkpoint', 4), ('rule_id', 64), ('rule_name', 128))),
    sa.Column('excerpt', sa.Text(), nullable=True),
    sa.Column('user_id', Str(128), nullable=True),
    sa.Column('user_name', Str(128), nullable=True),
    sa.Column('impact', Str(8), nullable=True),
    sa.Column('note', sa.Text(), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.Column('due_at', Str(32), nullable=True),
    sa.Column('late', sa.Boolean(), nullable=True),
    sa.Column('handled_by', Str(128), nullable=True),
    sa.Column('handled_at', Str(32), nullable=True),
    sa.Column('reply', sa.Text(), nullable=True),
    sa.Column('change_id', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    for k in ('status', 'event_id', 'rule_id', 'user_id'):
        op.create_index(op.f(f'ix_appeals_{k}'), 'appeals', [k])
    op.create_table('exemptions',
    sa.Column('id', Str(32), nullable=False),
    *(sa.Column(k, Str(n), nullable=True) for k, n in (('appeal_id', 32), ('rule_id', 64), ('app_id', 64), ('user_id', 128), ('until', 32), ('created_at', 32), ('ended_at', 32), ('ended_by', 128))),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_exemptions_until'), 'exemptions', ['until'])
    op.create_table('vendor_grants',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('status', Str(12), nullable=True),
    sa.Column('user_id', Str(128), nullable=True),
    sa.Column('user_name', Str(128), nullable=True),
    sa.Column('fns', sa.JSON(), nullable=False),
    sa.Column('hours', sa.Integer(), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('ticket', Str(80), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.Column('starts_at', Str(32), nullable=True),
    sa.Column('expires_at', Str(32), nullable=True),
    sa.Column('renewals', sa.Integer(), nullable=True),
    sa.Column('renewal', sa.JSON(), nullable=True),
    sa.Column('ended_at', Str(32), nullable=True),
    sa.Column('ended_by', Str(128), nullable=True),
    sa.Column('change_id', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    for k in ('status', 'user_id'):
        op.create_index(op.f(f'ix_vendor_grants_{k}'), 'vendor_grants', [k])


def downgrade():
    op.drop_table('vendor_grants')
    op.drop_table('exemptions')
    op.drop_table('appeals')
    with op.batch_alter_table('changes', schema=_schema()) as b:
        for k in ('payload', 'title', 'kind'):
            b.drop_column(k)
