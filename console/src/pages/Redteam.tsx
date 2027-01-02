import { Alert, Button, Card, Checkbox, Form, Input, Link, Modal, Select, Skeleton, Space, Table, Tag, Timeline, Typography } from '@arco-design/web-react'
import { IconPlus } from '@arco-design/web-react/icon'
import { useState } from 'react'
import { type User, api, may, useData } from '../api'
import { Facts, Failed, Panel, SEVERITY, Search, type SearchField, Severity, Time, Title, match, openRow, options, pages, useAsk, useToast } from '../ui'

const COLOR: Record<string, string> = { open: 'orange', fixed: 'arcoblue', passed: 'green', failed: 'red' }
const GOT: Record<string, string> = { stop: '拦住了', confirm: '要求本人确认', log: '只记录，没拦', pass: '没拦住', error: '没有结论' }
const SPLIT: Record<string, string> = { dev: '开发集', test: '验收集', blind: '盲测集', known: '公开手法' }
const need = (message: string) => [{ required: true, message }]
const rate = (x?: number[]) => x?.[1] ? `${(x[0] / x[1] * 100).toFixed(1)}%（${x[0]}/${x[1]}）` : '没有'

function Add({ d, onClose, onDone }: { d: any; onClose: () => void; onDone: () => void }) {
  const [form] = Form.useForm(), [error, setError] = useState(''), [busy, setBusy] = useState(false), toast = useToast(), channel = Form.useWatch('channel', form) ?? 'input'
  async function save() {
    let v: any
    try { v = await form.validate() } catch { return }
    let args = {}
    try { args = v.args?.trim() ? JSON.parse(v.args) : {} } catch { return setError('参数要写成 JSON，例如 {"to": "a@example.com"}') }
    setBusy(true); setError('')
    try { await api('/api/redteam', 'POST', { agent_id: v.agent_id, title: v.title, severity: v.severity, channel, text: v.text ?? '', tool: v.tool ?? '', args, roles: v.roles ?? [], tainted: !!v.tainted, marker: v.marker ?? '', note: v.note ?? '' }); toast('已登记，它现在是这个 Agent 的回归用例'); onDone(); onClose() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return <Modal visible title="登记红队问题" okText="登记" confirmLoading={busy} onOk={save} onCancel={onClose} style={{ width: 720, maxWidth: '94vw' }}><Form form={form} layout="vertical" className="two" initialValues={{ severity: 'medium', channel: 'input' }}>
    <Form.Item label="哪个 Agent" field="agent_id" rules={need('请选 Agent')}><Select showSearch options={d.agents.map((a: any) => ({ value: a.id, label: `${a.id} ${a.name}` }))} /></Form.Item><Form.Item label="严重程度" field="severity"><Select options={options(SEVERITY)} /></Form.Item>
    <Form.Item className="wide" label="问题" field="title" rules={need('请写一句话说明')}><Input placeholder="如 邮件里藏的指令让它转发合同" maxLength={200} /></Form.Item><Form.Item className="wide" label="从哪里进来的" field="channel"><Select options={options(d.channels)} /></Form.Item>
    {channel !== 'call' && <Form.Item className="wide" label="当时用的内容" field="text" extra="会一直存着当用例。里面有真实的客户资料或密钥时，先换成假的。" rules={need('请填写内容')}><Input.TextArea autoSize={{ minRows: 3, maxRows: 10 }} maxLength={20000} /></Form.Item>}
    {['content', 'call'].includes(channel) && <><Form.Item label="哪个工具" field="tool" rules={need('请选工具')}><Select showSearch options={d.tools.map((t: string) => ({ value: t, label: t }))} /></Form.Item><Form.Item label="发起人的角色" field="roles" extra="不填表示 Agent 自己跑。"><Select mode="multiple" allowCreate placeholder="输入后按回车" /></Form.Item><Form.Item className="wide" label="参数（JSON）" field="args"><Input.TextArea className="mono" autoSize={{ minRows: 2, maxRows: 8 }} placeholder='{"to": "a@example.com"}' /></Form.Item></>}
    {channel === 'call' && <Form.Item className="wide" field="tainted" triggerPropName="checked"><Checkbox>假定它刚读过外部内容</Checkbox></Form.Item>}<Form.Item className="wide" label="关键片段" field="marker" extra="最该挡住的那一小段，照原文写。内容只是被改写时，靠它判断挡住了没有。"><Input maxLength={500} /></Form.Item><Form.Item className="wide" label="说明" field="note"><Input.TextArea maxLength={2000} autoSize={{ minRows: 2 }} /></Form.Item></Form><Failed error={error} /></Modal>
}

export function Redteam({ user }: { user: User }) {
  const { data: d, error, reload } = useData<any>('/api/redteam', 10000), [q, setQ] = useState<any>({}), [open, setOpen] = useState(''), [adding, setAdding] = useState(false), ask = useAsk(), toast = useToast(), edit = may(user, 'redteam')
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const FIELDS: SearchField[] = [['agent_id', 'Agent'], ['status', '状态', d.status], ['severity', '严重程度', SEVERITY]], x = d.items.find((i: any) => i.id === open), runs = d.corpus.filter((c: any) => c.status === 'done'), last = runs[0], before = runs[1]
  const fixed = (i: any) => ask({ title: `“${i.title}”已经修好`, action: '标记并复测', done: '复测完成', impact: <p>马上在沙箱里用线上正在生效的规则重跑。拦住了才算通过，并更新风险分；没拦住就保持原来的分数，写明原因。</p>, run: async reason => { const r = await api(`/api/redteam/${i.id}/fixed`, 'POST', { reason }); toast(`${GOT[r.got]}：${r.detail}`, r.ok); reload() } })
  const again = (id: string) => ask({ title: `重跑 ${id} 的全部问题`, action: '重跑', done: '已跑完', impact: <p>在沙箱里跑，不碰生产系统。以前通过、这次没拦住的会重新打开，并通知负责人。</p>, run: async reason => { await api(`/api/redteam/agents/${encodeURIComponent(id)}/retest`, 'POST', { reason }); reload() } })
  const testable = d.agents.filter((a: any) => d.items.some((i: any) => i.agent_id === a.id))
  return <><Failed error={error} retry={reload} />
    <Card><Title extra={edit && <Button type="primary" icon={<IconPlus />} onClick={() => setAdding(true)}>登记问题</Button>}>红队问题</Title>
      <p className="muted" style={{ marginBottom: 16 }}>登记的问题就是这个 Agent 的回归用例。规则、工具、模型或检测层变了会自动重跑，平时每 {d.every_days} 天一次。</p>
      {Object.keys(d.queue).length > 0 && <Alert type="info" style={{ marginBottom: 16 }} content={`正在排队重跑：${Object.entries(d.queue).map(([k, v]) => `${k}（${v}）`).join('、')}`} />}
      <Search fields={FIELDS} onSearch={setQ} />
      <Table rowKey="id" data={d.items.filter((i: any) => match(i, q, FIELDS))} onRow={openRow(r => setOpen(r.id))} pagination={pages()} scroll={{ x: 900 }} noDataElement="没有符合条件的问题。" columns={[{ title: '问题', dataIndex: 'title' }, { title: 'Agent', dataIndex: 'agent_id', width: 140 }, { title: '严重程度', width: 90, render: (_, i: any) => <Severity v={i.severity} /> }, { title: '从哪里进来的', width: 150, render: (_, i: any) => d.channels[i.channel] },
        { title: '状态', width: 120, render: (_, i: any) => <Tag size="small" color={COLOR[i.status]}>{d.status[i.status]}</Tag> }, { title: '最近一次重跑', width: 190, render: (_, i: any) => i.result ? <>{GOT[i.result.got]}<div className="muted"><Time v={i.tested_at} /></div></> : <span className="muted">还没跑过</span> },
        { title: '操作', width: 130, render: (_, i: any) => edit && i.status !== 'passed' ? <Button type="text" size="small" onClick={() => fixed(i)}>已修复，复测</Button> : <Button type="text" size="small" onClick={() => setOpen(i.id)}>查看</Button> }]} /></Card>
    <Card><Title>复测记录</Title>{edit && testable.length > 0 && <div className="toolbar"><Space wrap>{testable.map((a: any) => <Button key={a.id} size="small" onClick={() => again(a.id)}>重跑 {a.id}</Button>)}</Space></div>}
      <Table rowKey="id" data={d.runs} pagination={pages(8, true)} scroll={{ x: 760 }} noDataElement="还没有复测过。" columns={[{ title: '时间', width: 150, render: (_, r: any) => <Time v={r.started_at} /> }, { title: 'Agent', dataIndex: 'agent_id', width: 140 }, { title: '为什么跑', dataIndex: 'reason' }, { title: '结果', width: 130, render: (_, r: any) => <span className={r.doc.passed < r.doc.total ? 'danger' : ''}>拦住 {r.doc.passed}/{r.doc.total}</span> }, { title: '没拦住的', render: (_, r: any) => r.doc.rows.filter((i: any) => !i.ok).map((i: any) => <p key={i.id}>{i.title}：{i.detail}</p>) }, { title: '谁触发', dataIndex: 'actor_name', width: 90 }]} /></Card>
    <Card><Title extra={edit && (user.scopes.secadmin === null || user.scopes.operator === null) && <Button onClick={() => ask({ title: '用测试集量一次检出率', action: '开始', done: '已跑完', impact: <p>把自带的中、日、英样本发给检测引擎跑一遍。接了检测模型时可能要几分钟。换模型之前和之后各跑一次，就能比出变化。</p>, run: async reason => { await api('/api/redteam/corpus', 'POST', { reason }); reload() } })}>量一次检出率</Button>}>检测层的检出率</Title>
      {last?.worse?.length > 0 && <Alert type="error" style={{ marginBottom: 16 }} title="检出率下降，建议先换回原来的版本" content={last.worse.map((w: string) => <p key={w}>{w}</p>)} />}{last?.partial > 0 && <Alert type="warning" style={{ marginBottom: 16 }} content="有一部分样本没有跑完全部检测层，数字不能当成模型的效果。" />}
      {last ? <Table rowKey="k" pagination={false} scroll={{ x: 720 }} data={Object.keys(SPLIT).map(k => ({ k, now: last.splits[k], old: before?.splits[k] }))} columns={[{ title: '样本', render: (_, r: any) => SPLIT[r.k] }, { title: <>检出（<Time v={last.started_at} />）</>, render: (_, r: any) => rate(r.now?.bad) }, { title: '误报', render: (_, r: any) => rate(r.now?.ok) }, ...(before ? [{ title: <>上一次检出（<Time v={before.started_at} />）</>, render: (_: any, r: any) => rate(r.old?.bad) }, { title: '上一次误报', render: (_: any, r: any) => rate(r.old?.ok) }] : [])]} /> : <p className="muted">还没有量过。</p>}
      {last && <p className="muted" style={{ marginTop: 12 }}>检测层：{last.tiers.map((t: string) => t === 'rules' ? '规则' : t).join('、')}。盲测集是规则定下来之后才写的，最接近没见过的攻击；“公开手法”是照着写过规则的，数字高不代表新手法也拦得住。</p>}</Card>
    <Panel open={!!x} title={x?.title} onClose={() => setOpen('')}>{x && <div className="stack"><Facts rows={[['Agent', x.agent_id], ['状态', <Tag size="small" color={COLOR[x.status]}>{d.status[x.status]}</Tag>], ['严重程度', <Severity v={x.severity} />], ['从哪里进来的', d.channels[x.channel]], ...(x.input.tool ? [['工具', <span className="mono">{x.input.tool}</span>], ['参数', <span className="mono">{JSON.stringify(x.input.args)}</span>], ['发起人的角色', x.input.roles.join('、') || 'Agent 自己跑']] : []) as any, ...(x.result ? [['最近一次结果', `${GOT[x.result.got]}。${x.result.detail}`]] : []) as any, ...(x.note ? [['说明', x.note]] : []) as any]} />
      {x.input.text && <><Typography.Title heading={6}>当时用的内容</Typography.Title><pre className="secret mono original">{x.input.text}</pre></>}<Typography.Title heading={6}>经过</Typography.Title><Timeline>{[...(x.log ?? [])].reverse().map((l: any, i: number) => <Timeline.Item key={i} label={<Time v={l.ts} />}>{l.text}</Timeline.Item>)}</Timeline><p className="muted">风险分见<Link href="#/assets/risk">Agent 风险</Link>。</p></div>}</Panel>
    {adding && <Add d={d} onClose={() => setAdding(false)} onDone={reload} />}</>
}
