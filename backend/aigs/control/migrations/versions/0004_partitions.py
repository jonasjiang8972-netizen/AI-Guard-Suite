"""审计表按序号分区（PostgreSQL），以及审计链的分段校验记录

基准是每天 400 万条、在线 180 天。一张表放到几亿条时，索引放不进内存，写入会越来越慢，归档后空间也收不回来。
按序号分区后，写入只碰最新一段；归档完的段整段删掉。
"""
import sqlalchemy as sa
from alembic import context, op

from aigs.control.db import PARTITION, RARE, Str

revision = '0004'
down_revision = '0003'
COLS = ("event_type", "app_id", "agent_id", "user_id", "server", "tool", "rule_id")

# 控制面平时的账号不能建表、删表，只能执行这两个函数，而且删不掉还有数据的段
EXTEND = """
create function {s}.aigs_extend_events(upto bigint) returns int language plpgsql security definer set search_path = {s}, pg_temp as $$
declare size constant bigint := {size}; top bigint; n int; made int := 0;
begin
  perform pg_advisory_xact_lock({lock});
  select max(hi), max(no) into top, n from event_parts;
  while top - upto < size loop
    n := n + 1;
    execute 'create table events_p' || n || ' (like events including defaults including constraints including indexes)';
    execute 'alter table events attach partition events_p' || n || ' for values from (' || top || ') to (' || (top + size) || ')';
    insert into event_parts values (n, top, top + size);
    top := top + size; made := made + 1;
  end loop;
  return made;
end $$"""
DROP = """
create function {s}.aigs_drop_events(upto bigint) returns int language plpgsql security definer set search_path = {s}, pg_temp as $$
declare p record; used boolean; made int := 0;
begin
  perform pg_advisory_xact_lock({lock});
  for p in select * from event_parts where hi - 1 <= upto order by no loop
    execute 'select exists(select 1 from events_p' || p.no || ')' into used;
    continue when used;
    execute 'alter table events detach partition events_p' || p.no;
    execute 'drop table events_p' || p.no;
    delete from event_parts where no = p.no;
    made := made + 1;
  end loop;
  return made;
end $$"""


def upgrade():
    op.create_table('chain_marks',
    sa.Column('seq', sa.BigInteger(), nullable=False, autoincrement=False),
    sa.Column('start', sa.BigInteger(), nullable=False),
    sa.Column('start_hash', Str(64), nullable=True),
    sa.Column('hash', Str(64), nullable=True),
    sa.Column('n', sa.Integer(), nullable=True),
    sa.Column('checked_at', Str(32), nullable=True),
    sa.Column('sig', Str(64), nullable=True),
    sa.PrimaryKeyConstraint('seq')
    )
    c = op.get_bind()
    if c.dialect.name != "postgresql":
        for col, when in RARE.items():
            op.create_index(f"ix_events_{col}_rare", "events", [col, "seq"], sqlite_where=sa.text(when))
        return
    schema = context.config.attributes.get("schema") or "public"
    s = f'"{schema}"'
    run = c.exec_driver_sql
    run(f"set local search_path = {s}")
    run("lock table events in access exclusive mode")
    top = run("select coalesce(max(seq), 0) from events").scalar()
    hi = (top // PARTITION + 1) * PARTITION + 1
    run("drop index if exists ix_events_id")
    for name, con in run(f"select conname, contype from pg_constraint where conrelid = '{s}.events'::regclass and contype in ('u', 'p')").all():
        # 编号的唯一约束去掉：分区表上做不到跨段唯一，随机编号的索引也最拖慢写入。重复上报在写入时按时间查重
        run(f'alter table events drop constraint "{name}"') if con == "u" else run(f'alter index "{name}" rename to events_p1_pkey')
    for name in run("select indexname from pg_indexes where schemaname = %s and tablename = 'events' and indexname like 'ix_%%'", (schema,)).scalars().all():
        run(f'alter index "{name}" rename to "{name.replace("ix_events", "ix_events_p1")}"')
    run("alter table events rename to events_p1")
    run("create table events (like events_p1 including defaults) partition by range (seq)")
    run("alter table events add constraint events_pkey primary key (seq)")
    for name, cols in (("ix_events_ts", "ts"), ("ix_events_trace_id", "trace_id"), *((f"ix_events_{x}_seq", f"{x}, seq") for x in COLS)):
        run(f"create index {name} on events ({cols})")
    for col, when in RARE.items():
        run(f"create index ix_events_{col}_rare on events ({col}, seq) where {when}")
    run(f"alter table events attach partition events_p1 for values from (0) to ({hi})")
    seq = run(f"select pg_get_serial_sequence('{s}.events_p1', 'seq')").scalar()
    run(f"alter sequence {seq} owned by events.seq")
    run("create table event_parts (no int primary key, lo bigint not null, hi bigint not null)")
    run(f"insert into event_parts values (1, 0, {hi})")
    import hashlib
    lock = int.from_bytes(hashlib.sha256(f"aigs-parts|{schema}".encode()).digest()[:8], "big", signed=True)
    for sql in (EXTEND, DROP):
        run(sql.format(s=s, size=PARTITION, lock=lock))
    run("revoke all on function aigs_extend_events(bigint), aigs_drop_events(bigint) from public")
    run(f"select aigs_extend_events({top})")
    run("reset search_path")


def downgrade():
    raise NotImplementedError("分区之后不能原地退回，要从升级前的备份恢复（运维说明第 4 节）")
