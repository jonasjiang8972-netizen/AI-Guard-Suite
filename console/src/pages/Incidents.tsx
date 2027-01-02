import { Alert, Button, Card, Checkbox, Dropdown, Form, Input, Link, Menu, Modal, Select, Skeleton, Space, Table, Tag, Timeline, Typography } from '@arco-design/web-react'
import { IconDown } from '@arco-design/web-react/icon'
import { useState } from 'react'
import { type User, api, may, useData } from '../api'
import { EFFECT, Facts, Failed, Panel, Reason, SEVERITY, Search, type SearchField, Severity, Time, Title, Trace, match, openRow, options, pages, useToast } from '../ui'
import { Dialog, need } from './Access'

const COLOR: Record<string, string> = { open: 'orange', handling: 'arcoblue', recycling: 'purple', closed: 'green' }
const GROUP: Record<string, string> = { direct: '直接执行', mark: '执行，并在事件上标注', approval: '提交流程审批，通过后执行', skip: '不处理' }

/** 处置：先看会分成哪几组、影响什么，再执行。 */
function Act({ d, ids, action, onClose, onDone }: { d: any; ids: string[]; action: string; onClose: () => void; onDone: () => void }) {
  const a = d.actions[action], [form] = Form.useForm(), [error, setError] = useState(''), [busy, setBusy] = useState(false), [result, setResult] = useState<any>(null), toast = useToast()
  const [seen, setSeen] = useState<any>(null)
  if (!seen && !error && !busy) { setBusy(true); api('/api/incidents/preview', 'POST', { ids, action }).then(setSeen).catch(e => setError(e.message)).finally(() => setBusy(false)) }
  const todo = seen ? ['direct', 'mark', 'approval'].reduce((n, k) => n + seen.groups[k].length, 0) : 0
  async function go() {
    let v: any
    try { v = await form.validate() } catch { return }
    setBusy(true); setError('')
    try {
      const r = await api('/api/incidents/run', 'POST', { ids, action, reason: v.reason })
      onDone()
      if (ids.length === 1 && r.done[0]?.ok) { toast(`已${a.label}，几秒内生效`); onClose() } else setResult(r)
    } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  const failed = result?.done.filter((x: any) => !x.ok) ?? []
  return <Modal visible title={ids.length > 1 ? `${a.label}：${ids.length} 个事件` : a.label} onCancel={onClose} style={{ width: 640, maxWidth: '94vw' }} footer={result ? <Button type="primary" onClick={onClose}>知道了</Button> : <Space><Button onClick={onClose}>取消</Button><Button type="primary" status={a.high ? 'danger' : 'default'} loading={busy} disabled={!todo} onClick={go}>{seen && seen.groups.approval.length === todo && todo ? '提交审批' : a.label}</Button></Space>}>
    {result ? <div className="stack">{result.done.length > failed.length && <p>{result.done.length - failed.length} 项已执行，几秒内生效。</p>}{failed.length > 0 && <p className="danger">{failed.length} 项没成功。</p>}{result.approval.length > 0 && <p>{result.approval.length} 项已提交审批，通过后执行。<Link href="#/rules/changes">去查看</Link></p>}{result.skip.length > 0 && <p className="muted">{result.skip.length} 项不用处理。</p>}{failed.map((x: any) => <p key={x.id} className="caution">{x.title}：{x.why}</p>)}</div>
      : <div className="stack"><Alert type={a.high ? 'warning' : 'info'} content={a.effect + '。'} />
        {seen && Object.keys(GROUP).filter(k => seen.groups[k].length).map(k => <div key={k}><Typography.Title heading={6}>{GROUP[k]}（{seen.groups[k].length}）</Typography.Title>{seen.groups[k].map((x: any) => <p key={x.id} className={k === 'skip' ? 'muted' : ''}>{x.title}{x.target && <span className="mono">　{x.target}</span>}{x.why && `　${x.why}`}</p>)}</div>)}
        {todo > 0 && <Form form={form} layout="vertical"><Reason /></Form>}</div>}<Failed error={error} /></Modal>
}

/** 关闭：结论、根因，顺手留下回归用例和规则建议。 */
function Close({ d, x, user, onClose, onDone }: { d: any; x: any; user: User; onClose: () => void; onDone: (r: any) => void }) {
  return <Dialog title="关闭事件" ok="关闭" done="已关闭" onClose={onClose} init={{ verdict: 'attack', channel: 'input' }} save={async v => {
    const finding = v.keep ? { agent_id: x.agent_id, title: v.title, severity: x.level, channel: v.channel, text: v.text, tool: v.channel === 'content' ? `${x.server}/${x.tool}` : '', marker: v.marker ?? '' } : null
    onDone(await api(`/api/incidents/${x.id}/close`, 'POST', { verdict: v.verdict, cause: v.cause, note: v.note, finding, draft: v.draft ?? '' }))
  }}>{(v: any) => <><Form.Item label="结论" field="verdict"><Select options={options(d.verdicts)} /></Form.Item><Form.Item label="根因" field="cause" rules={need('请选根因')}><Select options={options(d.causes)} /></Form.Item>
    <Form.Item label="说明" field="note" rules={need('请写明怎么发生的、怎么处理的')}><Input.TextArea maxLength={2000} autoSize={{ minRows: 2 }} /></Form.Item>
    {may(user, 'rules') && x.alerts.some((a: any) => a.rule_id) && <Form.Item label="规则建议" field="draft" extra="只生成草稿，还要测试和审批"><Select allowClear placeholder="不生成" options={[{ value: 'block', label: '以后拦截同类情况' }, { value: 'allow_log', label: '以后放行同类情况' }]} /></Form.Item>}
    {may(user, 'redteam') && x.agent_id && <Form.Item field="keep" triggerPropName="checked"><Checkbox>留作红队回归用例</Checkbox></Form.Item>}
    {v.keep && <><Form.Item label="用例名称" field="title" rules={need('请写一句话说明')}><Input maxLength={200} /></Form.Item><Form.Item label="从哪里进来的" field="channel"><Select options={options(Object.fromEntries(Object.entries(d.channels as Record<string, string>).filter(([k]) => k !== 'call' && (k !== 'content' || x.tool))))} /></Form.Item><Form.Item label="当时用的内容" field="text" extra="审计里没有原文，要手工填。有真实客户资料时先换成假的。" rules={need('请填写内容')}><Input.TextArea autoSize={{ minRows: 2, maxRows: 8 }} /></Form.Item><Form.Item label="关键片段" field="marker"><Input maxLength={500} /></Form.Item></>}</>}</Dialog>
}

export function Incidents({ user, arg }: { user: User; arg: string }) {
  const id = arg.split('/')[1] ?? '', { data: d, error, reload } = useData<any>('/api/incidents', 8000), one = useData<any>(id ? `/api/incidents/${id}` : null, 8000), x = one.data?.id === id ? one.data : null, trace = useData<any[]>(x?.trace_id ? `/api/traces/${x.trace_id}` : null)
  const [pick, setPick] = useState<string[]>([]), [q, setQ] = useState<any>({}), [act, setAct] = useState<any>(null), [closing, setClosing] = useState(false), [ways, setWays] = useState(false), [left, setLeft] = useState<any>(null), edit = may(user, 'alerts')
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const FIELDS: SearchField[] = [['title', '事件'], ['user_name|agent_id|app_id', '涉及谁'], ['server|tool', '服务或工具'], ['status', '状态', d.status], ['level', '风险', SEVERITY], ['id|trace_id', '编号']]
  const rows = d.items.filter((i: any) => match(i, q, FIELDS)), done = () => { reload(); one.reload(); setPick([]) }, chosen = pick.filter(k => rows.some((r: any) => r.id === k))
  return <><Card><Title extra={may(user, 'playbook') && <Button onClick={() => setWays(true)}>批量处置怎么走</Button>}>事件</Title><p className="muted" style={{ marginBottom: 16 }}>同一条链路上的告警合成一个事件，一起处理。{d.ticket ? '新事件会推到工单系统。' : ''}</p><Search fields={FIELDS} onSearch={v => { setQ(v); setPick([]) }} />
    {edit && <div className="toolbar"><span className="muted">{chosen.length ? `选中 ${chosen.length} 个` : '勾选后可以批量处置'}</span><Dropdown disabled={!chosen.length} droplist={<Menu onClickMenuItem={k => setAct({ ids: chosen, action: k })}>{d.can.map((k: string) => <Menu.Item key={k}>{d.actions[k].label}</Menu.Item>)}</Menu>}><Button type="primary" disabled={!chosen.length}>批量处置 <IconDown /></Button></Dropdown></div>}
    <Failed error={error} retry={reload} />
    <Table rowKey="id" data={rows} pagination={pages()} scroll={{ x: 980 }} onRow={openRow(r => { location.hash = `#/alerts/incidents/${r.id}` })} noDataElement="没有符合条件的事件。" rowSelection={edit ? { selectedRowKeys: pick, onChange: k => setPick(k as string[]), checkboxProps: (r: any) => ({ disabled: r.status === 'closed' }) } : undefined} columns={[
      { title: '风险', width: 70, render: (_, r: any) => <Severity v={r.level} /> }, { title: '事件', render: (_, r: any) => <><strong>{r.title}</strong><div className="mono muted">{[r.server, r.tool].filter(Boolean).join('/')}</div>{r.marks?.map((m: string) => <Tag key={m} size="small" style={{ marginRight: 4 }}>{m}</Tag>)}</> },
      { title: '涉及谁', render: (_, r: any) => <>{r.user_name || r.agent_id || r.app_id || <span className="muted">身份不明</span>}{r.user_name && r.agent_id && <div className="muted">经 {r.agent_id}</div>}</> }, { title: '告警', dataIndex: 'alerts', width: 70 },
      { title: '状态', width: 160, render: (_, r: any) => <Tag size="small" color={COLOR[r.status]}>{d.status[r.status]}</Tag> }, ...(d.ticket ? [{ title: '工单', width: 130, render: (_: any, r: any) => r.push?.ticket ? <>{r.push.ticket}<div className="muted">{r.push.ticket_status}</div></> : r.push?.state === 'failed' ? <span className="danger">没推成：{r.push.error}</span> : r.push?.state === 'queued' ? <span className="muted">等待推送</span> : '' }] : []), { title: '最近', width: 140, render: (_, r: any) => <Time v={r.updated_at} /> }]} /></Card>
    <Panel open={!!id} title={x?.title ?? '事件'} width={760} onClose={() => { setLeft(null); location.hash = '#/alerts/incidents' }}><Failed error={one.error} />{x && <div className="stack">
      {left && (left.finding || left.rule) && <Alert type="success" content={<>{left.finding && <p>已留作<Link href="#/rules/redteam">红队回归用例</Link>。</p>}{left.rule && <p>规则草稿已生成，<Link href={`#/rules/bench/${left.rule.rule_id}@${left.rule.version}`}>去测试</Link>。</p>}</>} />}
      <Facts rows={[['状态', <><Tag size="small" color={COLOR[x.status]}>{d.status[x.status]}</Tag>{x.marks?.map((m: string) => <Tag key={m} size="small" style={{ marginLeft: 4 }}>{m}</Tag>)}</>], ['风险', <Severity v={x.level} />], ['员工', x.user_name || '没有'], ['Agent', x.agent_id || '没有'], ['应用', x.app_id || '没有'], ...(x.server ? [['服务和工具', <span className="mono">{[x.server, x.tool].filter(Boolean).join('/')}</span>]] : []) as any, ['发现', <Time v={x.created_at} />], ['开始处理', <Time v={x.first_handled_at} />], ...(x.status === 'closed' ? [['结论', `${d.verdicts[x.verdict] ?? '告警逐条处理完'}${x.cause ? `，根因：${d.causes[x.cause]}` : ''}`], ['说明', x.cause_note || '没有'], ['关闭', <>{x.closed_by}　<Time v={x.closed_at} /></>]] : []) as any]} />
      {edit && x.status !== 'closed' && <div><Typography.Title heading={6}>处置</Typography.Title><Space wrap>{d.can.map((k: string) => <Button key={k} status={d.actions[k].high ? 'danger' : 'default'} disabled={!x.targets[k].target} title={x.targets[k].why} onClick={() => setAct({ ids: [x.id], action: k })}>{d.actions[k].label}</Button>)}<Button type="primary" disabled={x.status === 'recycling'} onClick={() => setClosing(true)}>关闭事件</Button></Space>{x.status === 'recycling' && <p className="muted" style={{ marginTop: 8 }}>停用的凭据确认回收之后才能关闭。</p>}</div>}
      {x.credentials.length > 0 && <div><Typography.Title heading={6}>停用的凭据</Typography.Title>{x.credentials.map((c: any) => <p key={c.id}>{c.name || c.ref}：{c.status === 'recycling' ? <span className="caution">等待确认回收。在凭据产品里轮换后，到<Link href="#/assets/identity/credentials">身份与令牌</Link>验证。</span> : '已确认回收'}</p>)}</div>}
      <div><Typography.Title heading={6}>告警（{x.alerts.length}）</Typography.Title>{x.alerts.map((a: any) => <p key={a.id}><Severity v={a.risk} />　<Link href={`#/alerts/${a.id}`}>{a.title}</Link>　{EFFECT[a.effect]}，{a.count} 次</p>)}</div>
      {x.log?.length > 0 && <div><Typography.Title heading={6}>处理记录</Typography.Title><Timeline>{[...x.log].reverse().map((l: any, i: number) => <Timeline.Item key={i} label={<Time v={l.ts} />}>{l.by}：{l.text}</Timeline.Item>)}</Timeline></div>}
      {x.trace_id && <div><Typography.Title heading={6}>完整链路</Typography.Title><p className="mono muted" style={{ marginBottom: 16 }}>{x.trace_id}</p><Failed error={trace.error} />{trace.data && <Trace rows={trace.data} />}</div>}</div>}</Panel>
    {act && <Act key={act.action + act.ids} d={d} {...act} onClose={() => setAct(null)} onDone={done} />}{closing && x && <Close d={d} x={x} user={user} onClose={() => setClosing(false)} onDone={r => { setLeft(r); done() }} />}
    {ways && <Dialog title="批量处置怎么走" done="已保存" onClose={() => setWays(false)} init={{ ways: Object.fromEntries(Object.entries(d.actions).map(([k, a]: any) => [k, a.way])) }} save={async v => { await api('/api/playbook', 'POST', v); reload() }}><p className="muted" style={{ marginBottom: 16 }}>只管一次处置多个事件的时候。单个处置由有权限的人确认后直接执行。</p>{Object.entries(d.actions).map(([k, a]: any) => <Form.Item key={k} label={a.label} field={`ways.${k}`}><Select options={options(d.ways)} /></Form.Item>)}<Reason /></Dialog>}</>
}
