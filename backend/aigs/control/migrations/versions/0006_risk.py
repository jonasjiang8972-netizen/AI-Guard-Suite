"""污点标记、一次任务的调用计数、风险分历史、红队问题和复测记录"""
import sqlalchemy as sa
from alembic import op

from aigs.control.db import Str

revision = '0006'
down_revision = '0005'


def _cols(*pairs):
    return [sa.Column(k, sa.Text() if n is None else Str(n), nullable=True) for k, n in pairs]


def upgrade():
    op.create_table('taints', sa.Column('id', Str(32), nullable=False), *_cols(('server', 64), ('until', 32)), sa.PrimaryKeyConstraint('id'))
    op.create_index(op.f('ix_taints_until'), 'taints', ['until'])
    op.create_table('task_state', sa.Column('id', Str(64), nullable=False), *_cols(('agent_id', 128), ('first_ts', 32), ('last_ts', 32)), sa.Column('doc', sa.JSON(), nullable=False), sa.PrimaryKeyConstraint('id'))
    for k in ('agent_id', 'last_ts'):
        op.create_index(op.f(f'ix_task_state_{k}'), 'task_state', [k])
    op.create_table('score_history', sa.Column('agent_id', Str(64), nullable=False), sa.Column('day', Str(10), nullable=False), sa.Column('total', sa.Integer(), nullable=True), *_cols(('level', 8)),
                    sa.Column('doc', sa.JSON(), nullable=False), sa.PrimaryKeyConstraint('agent_id', 'day'))
    op.create_table('findings', sa.Column('id', Str(32), nullable=False), *_cols(('agent_id', 64), ('title', 200), ('severity', 8), ('channel', 12)), sa.Column('input', sa.JSON(), nullable=False),
                    *_cols(('source', 40), ('note', None), ('status', 12), ('created_at', 32), ('created_name', 128), ('fixed_at', 32), ('fixed_name', 128), ('fixed_note', None), ('tested_at', 32)),
                    sa.Column('result', sa.JSON(), nullable=True), sa.Column('log', sa.JSON(), nullable=True), sa.PrimaryKeyConstraint('id'))
    for k in ('agent_id', 'status'):
        op.create_index(op.f(f'ix_findings_{k}'), 'findings', [k])
    op.create_table('redteam_runs', sa.Column('id', Str(32), nullable=False), *_cols(('kind', 12), ('agent_id', 64), ('reason', 200), ('status', 12), ('started_at', 32), ('finished_at', 32), ('actor_name', 128)),
                    sa.Column('doc', sa.JSON(), nullable=False), sa.PrimaryKeyConstraint('id'))
    for k in ('kind', 'agent_id', 'started_at'):
        op.create_index(op.f(f'ix_redteam_runs_{k}'), 'redteam_runs', [k])


def downgrade():
    for t in ('redteam_runs', 'findings', 'score_history', 'task_state', 'taints'):
        op.drop_table(t)
