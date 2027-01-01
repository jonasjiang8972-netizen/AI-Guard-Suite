"""基线：第六批为止的全部表"""
import sqlalchemy as sa
from alembic import op

from aigs.control.db import Str

revision = '0001'
down_revision = None


def upgrade():
    op.create_table('activations',
    sa.Column('n', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), autoincrement=True, nullable=False),
    sa.Column('rule_id', Str(64), nullable=True),
    sa.Column('version', sa.Integer(), nullable=True),
    sa.Column('previous', sa.Integer(), nullable=True),
    sa.Column('ts', Str(32), nullable=True),
    sa.Column('kind', Str(16), nullable=True),
    sa.Column('actor', Str(128), nullable=True),
    sa.Column('actor_name', Str(128), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('batch', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('n')
    )
    with op.batch_alter_table('activations', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_activations_rule_id'), ['rule_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_activations_ts'), ['ts'], unique=False)

    op.create_table('activity',
    sa.Column('kind', Str(8), nullable=False),
    sa.Column('id', Str(160), nullable=False),
    sa.Column('first_ts', Str(32), nullable=True),
    sa.Column('last_ts', Str(32), nullable=True),
    sa.Column('calls', sa.Integer(), nullable=True),
    sa.Column('noticed', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('kind', 'id')
    )
    op.create_table('agents',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.Column('updated_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('alerts',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('key', Str(400), nullable=True),
    sa.Column('status', Str(20), nullable=True),
    sa.Column('severity', Str(8), nullable=True),
    sa.Column('rule_id', Str(64), nullable=True),
    sa.Column('rule_name', Str(128), nullable=True),
    sa.Column('checkpoint', Str(4), nullable=True),
    sa.Column('title', Str(300), nullable=True),
    sa.Column('app_id', Str(64), nullable=True),
    sa.Column('agent_id', Str(128), nullable=True),
    sa.Column('user_name', Str(128), nullable=True),
    sa.Column('server', Str(64), nullable=True),
    sa.Column('tool', Str(128), nullable=True),
    sa.Column('mode', Str(8), nullable=True),
    sa.Column('effect', Str(16), nullable=True),
    sa.Column('count', sa.Integer(), nullable=True),
    sa.Column('first_ts', Str(32), nullable=True),
    sa.Column('last_ts', Str(32), nullable=True),
    sa.Column('trace_id', Str(64), nullable=True),
    sa.Column('event_id', Str(64), nullable=True),
    sa.Column('handled_by', Str(128), nullable=True),
    sa.Column('note', sa.Text(), nullable=True),
    sa.Column('risk', Str(8), nullable=True),
    sa.Column('suggestion', Str(16), nullable=True),
    sa.Column('risk_reason', sa.Text(), nullable=True),
    sa.Column('factors', sa.JSON(), nullable=True),
    sa.Column('covered_by', Str(128), nullable=True),
    sa.Column('signature', Str(100), nullable=True),
    sa.Column('handling', Str(16), nullable=True),
    sa.Column('handled_at', Str(32), nullable=True),
    sa.Column('draft_rule', Str(80), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('alerts', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_alerts_key'), ['key'], unique=False)
        batch_op.create_index(batch_op.f('ix_alerts_last_ts'), ['last_ts'], unique=False)
        batch_op.create_index(batch_op.f('ix_alerts_signature'), ['signature'], unique=False)
        batch_op.create_index(batch_op.f('ix_alerts_status'), ['status'], unique=False)

    op.create_table('approvals',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('route', sa.JSON(), nullable=False),
    sa.Column('level', sa.Integer(), nullable=True),
    sa.Column('user_id', Str(128), nullable=True),
    sa.Column('user_name', Str(128), nullable=True),
    sa.Column('deadline', Str(32), nullable=True),
    sa.Column('degraded', Str(300), nullable=True),
    sa.Column('im_user', Str(160), nullable=True),
    sa.Column('reference', Str(160), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('apps',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.Column('updated_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('bindings',
    sa.Column('channel', Str(32), nullable=False),
    sa.Column('user_id', Str(128), nullable=False),
    sa.Column('user_name', Str(128), nullable=True),
    sa.Column('im_user', Str(160), nullable=True),
    sa.Column('approver', sa.Boolean(), nullable=True),
    sa.Column('proven', sa.Boolean(), nullable=True),
    sa.Column('bound_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('channel', 'user_id'),
    sa.UniqueConstraint('channel', 'im_user')
    )
    op.create_table('changes',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('rule_id', Str(64), nullable=True),
    sa.Column('version', sa.Integer(), nullable=True),
    sa.Column('status', Str(16), nullable=True),
    sa.Column('author', Str(128), nullable=True),
    sa.Column('author_name', Str(128), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.Column('decided_by', Str(128), nullable=True),
    sa.Column('decided_name', Str(128), nullable=True),
    sa.Column('decided_at', Str(32), nullable=True),
    sa.Column('comment', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('channel_state',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('status', Str(8), nullable=True),
    sa.Column('error', Str(300), nullable=True),
    sa.Column('checked_at', Str(32), nullable=True),
    sa.Column('callback_at', Str(32), nullable=True),
    sa.Column('bad_at', Str(32), nullable=True),
    sa.Column('bad_reason', Str(200), nullable=True),
    sa.Column('bad_count', sa.Integer(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('confirmations',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('status', Str(16), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.Column('expires_at', Str(32), nullable=True),
    sa.Column('user_id', Str(128), nullable=True),
    sa.Column('user_name', Str(128), nullable=True),
    sa.Column('app_id', Str(64), nullable=True),
    sa.Column('agent_id', Str(128), nullable=True),
    sa.Column('server', Str(64), nullable=True),
    sa.Column('tool', Str(128), nullable=True),
    sa.Column('args_hash', Str(64), nullable=True),
    sa.Column('key_params', sa.JSON(), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('rule_id', Str(64), nullable=True),
    sa.Column('trace_id', Str(64), nullable=True),
    sa.Column('token_hash', Str(64), nullable=True),
    sa.Column('decided_at', Str(32), nullable=True),
    sa.Column('redeemed_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('confirmations', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_confirmations_status'), ['status'], unique=False)
        batch_op.create_index(batch_op.f('ix_confirmations_user_id'), ['user_id'], unique=False)

    op.create_table('connectors',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.Column('updated_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('credentials',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('ref', Str(400), nullable=False),
    sa.Column('name', Str(160), nullable=True),
    sa.Column('kind', Str(24), nullable=True),
    sa.Column('owner', Str(128), nullable=True),
    sa.Column('replaceable', Str(8), nullable=True),
    sa.Column('expires_at', Str(32), nullable=True),
    sa.Column('rotate_days', sa.Integer(), nullable=True),
    sa.Column('status', Str(16), nullable=True),
    sa.Column('fingerprint', Str(64), nullable=True),
    sa.Column('version', sa.Integer(), nullable=True),
    sa.Column('rotated_at', Str(32), nullable=True),
    sa.Column('checked_at', Str(32), nullable=True),
    sa.Column('check_result', Str(200), nullable=True),
    sa.Column('verified', Str(16), nullable=True),
    sa.Column('old_fingerprint', Str(64), nullable=True),
    sa.Column('old_version', sa.Integer(), nullable=True),
    sa.Column('log', sa.JSON(), nullable=True),
    sa.Column('noticed', Str(80), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('ref')
    )
    op.create_table('deliveries',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('kind', Str(8), nullable=True),
    sa.Column('channel', Str(32), nullable=True),
    sa.Column('approval_id', Str(32), nullable=True),
    sa.Column('to', sa.JSON(), nullable=True),
    sa.Column('user_id', Str(128), nullable=True),
    sa.Column('user_name', Str(128), nullable=True),
    sa.Column('level', Str(60), nullable=True),
    sa.Column('payload', sa.JSON(), nullable=True),
    sa.Column('status', Str(12), nullable=True),
    sa.Column('attempts', sa.Integer(), nullable=True),
    sa.Column('next_at', Str(32), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.Column('sent_at', Str(32), nullable=True),
    sa.Column('error', Str(300), nullable=True),
    sa.Column('message_id', Str(200), nullable=True),
    sa.Column('clicked_at', Str(32), nullable=True),
    sa.Column('result', Str(200), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('deliveries', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_deliveries_approval_id'), ['approval_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_deliveries_status'), ['status'], unique=False)

    op.create_table('discovered',
    sa.Column('key', Str(200), nullable=False),
    sa.Column('kind', Str(16), nullable=True),
    sa.Column('name', Str(160), nullable=True),
    sa.Column('source', Str(32), nullable=True),
    sa.Column('status', Str(16), nullable=True),
    sa.Column('count', sa.Integer(), nullable=True),
    sa.Column('first_ts', Str(32), nullable=True),
    sa.Column('last_ts', Str(32), nullable=True),
    sa.Column('detail', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('key')
    )
    op.create_table('domains',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.Column('updated_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('events',
    sa.Column('seq', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), autoincrement=True, nullable=False),
    sa.Column('id', Str(64), nullable=False),
    sa.Column('ts', Str(32), nullable=True),
    sa.Column('event_type', Str(32), nullable=True),
    sa.Column('trace_id', Str(64), nullable=True),
    sa.Column('checkpoint', Str(4), nullable=True),
    sa.Column('app_id', Str(64), nullable=True),
    sa.Column('agent_id', Str(128), nullable=True),
    sa.Column('user_id', Str(128), nullable=True),
    sa.Column('server', Str(64), nullable=True),
    sa.Column('tool', Str(128), nullable=True),
    sa.Column('decision', Str(16), nullable=True),
    sa.Column('effect', Str(16), nullable=True),
    sa.Column('mode', Str(8), nullable=True),
    sa.Column('rule_id', Str(64), nullable=True),
    sa.Column('severity', Str(8), nullable=True),
    sa.Column('latency_ms', sa.Float(), nullable=True),
    sa.Column('payload', sa.Text(), nullable=False),
    sa.Column('prev_hash', Str(64), nullable=True),
    sa.Column('hash', Str(64), nullable=True),
    sa.PrimaryKeyConstraint('seq'),
    sa.UniqueConstraint('id')
    )
    with op.batch_alter_table('events', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_events_event_type'), ['event_type'], unique=False)
        batch_op.create_index('ix_events_filter', ['app_id', 'agent_id', 'ts'], unique=False)
        batch_op.create_index(batch_op.f('ix_events_trace_id'), ['trace_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_events_ts'), ['ts'], unique=False)

    op.create_table('heartbeats',
    sa.Column('component', Str(32), nullable=False),
    sa.Column('ts', Str(32), nullable=True),
    sa.Column('revision', sa.Integer(), nullable=True),
    sa.PrimaryKeyConstraint('component')
    )
    op.create_table('im_channels',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.Column('updated_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('kv',
    sa.Column('k', Str(64), nullable=False),
    sa.Column('v', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('k')
    )
    op.create_table('notify_routes',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.Column('updated_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('originals',
    sa.Column('event_id', Str(64), nullable=False),
    sa.Column('app_id', Str(64), nullable=True),
    sa.Column('trace_id', Str(64), nullable=True),
    sa.Column('ts', Str(32), nullable=True),
    sa.Column('expires_at', Str(32), nullable=True),
    sa.Column('kid', Str(16), nullable=True),
    sa.Column('nonce', Str(24), nullable=True),
    sa.Column('data', sa.Text(), nullable=True),
    sa.Column('cut', sa.Boolean(), nullable=True),
    sa.PrimaryKeyConstraint('event_id')
    )
    with op.batch_alter_table('originals', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_originals_app_id'), ['app_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_originals_expires_at'), ['expires_at'], unique=False)

    op.create_table('people',
    sa.Column('id', Str(128), nullable=False),
    sa.Column('name', Str(128), nullable=True),
    sa.Column('idp_roles', sa.JSON(), nullable=True),
    sa.Column('last_seen', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('reports',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('rule_id', Str(64), nullable=True),
    sa.Column('version', sa.Integer(), nullable=True),
    sa.Column('status', Str(16), nullable=True),
    sa.Column('started_at', Str(32), nullable=True),
    sa.Column('destroyed_at', Str(32), nullable=True),
    sa.Column('actor_name', Str(128), nullable=True),
    sa.Column('rerun_of', Str(32), nullable=True),
    sa.Column('consistent', sa.Boolean(), nullable=True),
    sa.Column('purpose', Str(16), nullable=True),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('reports', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_reports_rule_id'), ['rule_id'], unique=False)

    op.create_table('revocations',
    sa.Column('kind', Str(8), nullable=False),
    sa.Column('id', Str(160), nullable=False),
    sa.Column('since', sa.Integer(), nullable=True),
    sa.Column('ts', Str(32), nullable=True),
    sa.Column('actor_name', Str(128), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('kind', 'id')
    )
    op.create_table('role_assignments',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('user_id', Str(128), nullable=True),
    sa.Column('user_name', Str(128), nullable=True),
    sa.Column('role', Str(16), nullable=True),
    sa.Column('domains', sa.JSON(none_as_null=True), nullable=True),
    sa.Column('expires_at', Str(32), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('granted_by', Str(128), nullable=True),
    sa.Column('granted_name', Str(128), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.Column('revoked_at', Str(32), nullable=True),
    sa.Column('revoked_name', Str(128), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('role_assignments', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_role_assignments_user_id'), ['user_id'], unique=False)

    op.create_table('rule_hits',
    sa.Column('n', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), autoincrement=True, nullable=False),
    sa.Column('event_id', Str(64), nullable=True),
    sa.Column('rule_id', Str(64), nullable=True),
    sa.Column('ts', Str(32), nullable=True),
    sa.Column('mode', Str(8), nullable=True),
    sa.Column('enforced', sa.Boolean(), nullable=True),
    sa.PrimaryKeyConstraint('n')
    )
    with op.batch_alter_table('rule_hits', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_rule_hits_rule_id'), ['rule_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_rule_hits_ts'), ['ts'], unique=False)

    op.create_table('rule_versions',
    sa.Column('rule_id', Str(64), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.Column('source', Str(32), nullable=True),
    sa.Column('previous', sa.Integer(), nullable=True),
    sa.Column('author', Str(128), nullable=True),
    sa.Column('author_name', Str(128), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.Column('approved_by', Str(128), nullable=True),
    sa.Column('activated_at', Str(32), nullable=True),
    sa.Column('stage', Str(16), nullable=True),
    sa.Column('report_id', Str(32), nullable=True),
    sa.Column('shadow_from', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('rule_id', 'version')
    )
    op.create_table('rules',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('active_version', sa.Integer(), nullable=True),
    sa.Column('latest_version', sa.Integer(), nullable=False),
    sa.Column('created_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('samples',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('rule_id', Str(64), nullable=True),
    sa.Column('name', Str(200), nullable=True),
    sa.Column('expect', Str(16), nullable=True),
    sa.Column('input', sa.JSON(), nullable=False),
    sa.Column('author_name', Str(128), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('samples', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_samples_rule_id'), ['rule_id'], unique=False)

    op.create_table('secrets',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('fingerprint', Str(64), nullable=True),
    sa.Column('category', Str(40), nullable=True),
    sa.Column('source', Str(160), nullable=True),
    sa.Column('path', Str(500), nullable=True),
    sa.Column('line', sa.Integer(), nullable=True),
    sa.Column('owner', Str(128), nullable=True),
    sa.Column('status', Str(16), nullable=True),
    sa.Column('note', sa.Text(), nullable=True),
    sa.Column('present', sa.Boolean(), nullable=True),
    sa.Column('first_seen', Str(32), nullable=True),
    sa.Column('last_seen', Str(32), nullable=True),
    sa.Column('handled_by', Str(128), nullable=True),
    sa.Column('handled_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('secrets', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_secrets_fingerprint'), ['fingerprint'], unique=False)
        batch_op.create_index(batch_op.f('ix_secrets_source'), ['source'], unique=False)
        batch_op.create_index(batch_op.f('ix_secrets_status'), ['status'], unique=False)

    op.create_table('servers',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.Column('updated_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('settings',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('doc', sa.JSON(), nullable=False),
    sa.Column('updated_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('shadow_counts',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('rule_id', Str(64), nullable=True),
    sa.Column('version', sa.Integer(), nullable=True),
    sa.Column('day', Str(10), nullable=True),
    sa.Column('app_id', Str(64), nullable=True),
    sa.Column('evaluated', sa.Integer(), nullable=True),
    sa.Column('hits', sa.Integer(), nullable=True),
    sa.Column('stop', sa.Integer(), nullable=True),
    sa.Column('confirm', sa.Integer(), nullable=True),
    sa.Column('new_stop', sa.Integer(), nullable=True),
    sa.Column('new_pass', sa.Integer(), nullable=True),
    sa.Column('skipped', sa.Integer(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('shadow_counts', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_shadow_counts_rule_id'), ['rule_id'], unique=False)

    op.create_table('shadow_records',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('rule_id', Str(64), nullable=True),
    sa.Column('version', sa.Integer(), nullable=True),
    sa.Column('ts', Str(32), nullable=True),
    sa.Column('trace_id', Str(64), nullable=True),
    sa.Column('app_id', Str(64), nullable=True),
    sa.Column('agent_id', Str(128), nullable=True),
    sa.Column('tool', Str(200), nullable=True),
    sa.Column('would', Str(8), nullable=True),
    sa.Column('live', Str(8), nullable=True),
    sa.Column('change', Str(12), nullable=True),
    sa.Column('detail', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('shadow_records', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_shadow_records_rule_id'), ['rule_id'], unique=False)

    op.create_table('sources',
    sa.Column('kind', Str(8), nullable=False),
    sa.Column('id', Str(160), nullable=False),
    sa.Column('source', Str(64), nullable=False),
    sa.Column('first_ts', Str(32), nullable=True),
    sa.Column('last_ts', Str(32), nullable=True),
    sa.Column('calls', sa.Integer(), nullable=True),
    sa.PrimaryKeyConstraint('kind', 'id', 'source')
    )
    op.create_table('sts_keys',
    sa.Column('kid', Str(64), nullable=False),
    sa.Column('jwk', sa.JSON(), nullable=False),
    sa.Column('seen_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('kid')
    )
    op.create_table('unmask_grants',
    sa.Column('id', Str(32), nullable=False),
    sa.Column('status', Str(12), nullable=True),
    sa.Column('viewer_id', Str(128), nullable=True),
    sa.Column('viewer_name', Str(128), nullable=True),
    sa.Column('apps', sa.JSON(), nullable=True),
    sa.Column('trace_id', Str(64), nullable=True),
    sa.Column('hours', sa.Integer(), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('requested_by', Str(128), nullable=True),
    sa.Column('requested_name', Str(128), nullable=True),
    sa.Column('created_at', Str(32), nullable=True),
    sa.Column('decided_by', Str(128), nullable=True),
    sa.Column('decided_name', Str(128), nullable=True),
    sa.Column('decided_at', Str(32), nullable=True),
    sa.Column('comment', sa.Text(), nullable=True),
    sa.Column('expires_at', Str(32), nullable=True),
    sa.Column('ended_at', Str(32), nullable=True),
    sa.Column('views', sa.Integer(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('unmask_grants', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_unmask_grants_status'), ['status'], unique=False)

    op.create_table('usage_hours',
    sa.Column('kind', Str(8), nullable=False),
    sa.Column('id', Str(160), nullable=False),
    sa.Column('hour', Str(13), nullable=False),
    sa.Column('calls', sa.Integer(), nullable=True),
    sa.PrimaryKeyConstraint('kind', 'id', 'hour')
    )
    op.create_table('users',
    sa.Column('id', Str(64), nullable=False),
    sa.Column('external_id', Str(160), nullable=True),
    sa.Column('user_name', Str(160), nullable=True),
    sa.Column('display_name', Str(160), nullable=True),
    sa.Column('emails', sa.JSON(), nullable=True),
    sa.Column('department', Str(160), nullable=True),
    sa.Column('active', sa.Boolean(), nullable=True),
    sa.Column('deleted', sa.Boolean(), nullable=True),
    sa.Column('updated_at', Str(32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_users_external_id'), ['external_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_users_user_name'), ['user_name'], unique=False)



def downgrade():
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_users_user_name'))
        batch_op.drop_index(batch_op.f('ix_users_external_id'))

    op.drop_table('users')
    op.drop_table('usage_hours')
    with op.batch_alter_table('unmask_grants', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_unmask_grants_status'))

    op.drop_table('unmask_grants')
    op.drop_table('sts_keys')
    op.drop_table('sources')
    with op.batch_alter_table('shadow_records', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_shadow_records_rule_id'))

    op.drop_table('shadow_records')
    with op.batch_alter_table('shadow_counts', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_shadow_counts_rule_id'))

    op.drop_table('shadow_counts')
    op.drop_table('settings')
    op.drop_table('servers')
    with op.batch_alter_table('secrets', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_secrets_status'))
        batch_op.drop_index(batch_op.f('ix_secrets_source'))
        batch_op.drop_index(batch_op.f('ix_secrets_fingerprint'))

    op.drop_table('secrets')
    with op.batch_alter_table('samples', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_samples_rule_id'))

    op.drop_table('samples')
    op.drop_table('rules')
    op.drop_table('rule_versions')
    with op.batch_alter_table('rule_hits', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_rule_hits_ts'))
        batch_op.drop_index(batch_op.f('ix_rule_hits_rule_id'))

    op.drop_table('rule_hits')
    with op.batch_alter_table('role_assignments', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_role_assignments_user_id'))

    op.drop_table('role_assignments')
    op.drop_table('revocations')
    with op.batch_alter_table('reports', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_reports_rule_id'))

    op.drop_table('reports')
    op.drop_table('people')
    with op.batch_alter_table('originals', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_originals_expires_at'))
        batch_op.drop_index(batch_op.f('ix_originals_app_id'))

    op.drop_table('originals')
    op.drop_table('notify_routes')
    op.drop_table('kv')
    op.drop_table('im_channels')
    op.drop_table('heartbeats')
    with op.batch_alter_table('events', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_events_ts'))
        batch_op.drop_index(batch_op.f('ix_events_trace_id'))
        batch_op.drop_index('ix_events_filter')
        batch_op.drop_index(batch_op.f('ix_events_event_type'))

    op.drop_table('events')
    op.drop_table('domains')
    op.drop_table('discovered')
    with op.batch_alter_table('deliveries', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_deliveries_status'))
        batch_op.drop_index(batch_op.f('ix_deliveries_approval_id'))

    op.drop_table('deliveries')
    op.drop_table('credentials')
    op.drop_table('connectors')
    with op.batch_alter_table('confirmations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_confirmations_user_id'))
        batch_op.drop_index(batch_op.f('ix_confirmations_status'))

    op.drop_table('confirmations')
    op.drop_table('channel_state')
    op.drop_table('changes')
    op.drop_table('bindings')
    op.drop_table('apps')
    op.drop_table('approvals')
    with op.batch_alter_table('alerts', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_alerts_status'))
        batch_op.drop_index(batch_op.f('ix_alerts_signature'))
        batch_op.drop_index(batch_op.f('ix_alerts_last_ts'))
        batch_op.drop_index(batch_op.f('ix_alerts_key'))

    op.drop_table('alerts')
    op.drop_table('agents')
    op.drop_table('activity')
    with op.batch_alter_table('activations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_activations_ts'))
        batch_op.drop_index(batch_op.f('ix_activations_rule_id'))

    op.drop_table('activations')
