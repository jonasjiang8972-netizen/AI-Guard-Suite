"""事件中心、外部方、语言统计、服务商分析记录"""
import sqlalchemy as sa
from alembic import context, op

from aigs.control.db import Str

revision = '0007'
down_revision = '0006'


def _schema():
    return context.config.attributes.get("schema") if op.get_bind().dialect.name == "postgresql" else None


def _cols(*pairs):
    return [sa.Column(k, sa.Text() if n is None else Str(n), nullable=True) for k, n in pairs]


def upgrade():
    op.add_column('alerts', sa.Column('incident_id', Str(32), nullable=True), schema=_schema())
    op.create_index(op.f('ix_alerts_incident_id'), 'alerts', ['incident_id'], schema=_schema())
    op.create_table('incidents', sa.Column('id', Str(32), nullable=False), *_cols(('trace_id', 64), ('title', 300), ('level', 8), ('status', 12), ('created_at', 32), ('updated_at', 32), ('app_id', 64), ('agent_id', 128), ('user_id', 128), ('user_name', 128),
                    ('server', 64), ('tool', 128), ('credential', 400)), *(sa.Column(k, sa.JSON(), nullable=True) for k in ('marks', 'waiting', 'log', 'push')),
                    *_cols(('first_handled_at', 32), ('verdict', 16), ('cause', 16), ('cause_note', None), ('closed_at', 32), ('closed_by', 128)), sa.PrimaryKeyConstraint('id'))
    for k in ('trace_id', 'status', 'updated_at'):
        op.create_index(op.f(f'ix_incidents_{k}'), 'incidents', [k])
    op.create_table('partners', sa.Column('id', Str(64), nullable=False), sa.Column('doc', sa.JSON(), nullable=False), sa.Column('updated_at', Str(32), nullable=True), sa.PrimaryKeyConstraint('id'))
    op.create_table('lang_daily', *(sa.Column(k, Str(n), nullable=False) for k, n in (('day', 10), ('lang', 8), ('app_id', 64))), sa.Column('calls', sa.Integer(), nullable=True), sa.Column('last_ts', Str(32), nullable=True), sa.PrimaryKeyConstraint('day', 'lang', 'app_id'))
    op.create_table('analysis_runs', sa.Column('id', Str(32), nullable=False), *_cols(('ts', 32), ('user_id', 128), ('user_name', 128), ('purpose', None)), sa.Column('doc', sa.JSON(), nullable=False), sa.Column('taken', sa.Integer(), nullable=True), sa.PrimaryKeyConstraint('id'))
    op.create_index(op.f('ix_analysis_runs_ts'), 'analysis_runs', ['ts'])


def downgrade():
    for t in ('analysis_runs', 'lang_daily', 'partners', 'incidents'):
        op.drop_table(t)
    with op.batch_alter_table('alerts', schema=_schema()) as b:
        b.drop_index(op.f('ix_alerts_incident_id'))
        b.drop_column('incident_id')
