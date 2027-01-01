"""控制台会话、共用的签名密钥、应用改动的确认"""
import sqlalchemy as sa
from alembic import op

from aigs.control.db import Str

revision = '0003'
down_revision = '0002'


def upgrade():
    op.create_table('sessions',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('user_id', Str(128), nullable=True),
    sa.Column('claims', sa.JSON(), nullable=False),
    sa.Column('created_at', Str(32), nullable=True),
    sa.Column('seen_at', Str(32), nullable=True),
    sa.Column('expires_at', Str(32), nullable=True),
    sa.Column('agent', Str(200), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_sessions_user_id'), 'sessions', ['user_id'])
    op.create_index(op.f('ix_sessions_expires_at'), 'sessions', ['expires_at'])
    op.create_table('app_changes',
    sa.Column('app_id', Str(64), nullable=False),
    sa.Column('changes', sa.JSON(), nullable=False),
    sa.Column('by', Str(128), nullable=True),
    sa.Column('by_name', Str(128), nullable=True),
    sa.Column('at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('app_id')
    )
    op.create_table('signing_keys',
    sa.Column('kid', Str(64), nullable=False),
    sa.Column('jwk', sa.JSON(), nullable=False),
    sa.Column('secret', sa.JSON(), nullable=False),
    sa.Column('active_at', Str(32), nullable=True),
    sa.Column('retire_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('kid')
    )


def downgrade():
    op.drop_table('signing_keys')
    op.drop_table('app_changes')
    op.drop_table('sessions')
