import { Alert, Button, Card, Checkbox, Empty, Form, Input, InputNumber, Link, Modal, Radio, Skeleton, Space, Table, Tag } from '@arco-design/web-react'
import { useEffect, useState } from 'react'
import { type User, api, may, useData } from '../api'
import { Facts, Failed, Panel, Time, Title, openRow, pages, useAsk, useToast } from '../ui'

const COLOR: Record<string, string> = { open: 'orange', waiting: 'arcoblue', allowed: 'green', adjust: 'purple', upheld: 'gray' }
export const State = ({ x }: { x: any }) => <Tag size="small" color={COLOR[x.status]}>{x.status_text}</Tag>
const left = (m: number | null) => m == null ? '' : m < 0 ? <span className="caution">超时 {m > -60 ? `${-m} 分钟` : `${Math.round(-m / 60)} 小时`}</span> : m < 60 ? <span className="caution">{m} 分钟</span> : `${Math.floor(m / 60)} 小时`

/** 提申诉：员工从拦截提示里的链接进来，编号已经带上。 */
export function AskAppeal({ id = '', onClose, onDone }: { id?: string; onClose: () => void; onDone: () => void }) {
  const [form] = Form.useForm(), [error, setError] = useState(''), [busy, setBusy] = useState(false), toast = useToast()
  useEffect(() => { form.setFieldValue('event_id', id) }, [id])
  async function submit() {
    let v: any
    try { v = await form.validate() } catch { return }
    setBusy(true); setError('')
    try { await api('/api/appeals/mine', 'POST', { ...v, event_id: v.event_id.trim() }); toast('已提交，处理结果会显示在这里'); onDone(); onClose() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return <Modal visible title="申诉误拦" okText="提交" confirmLoading={busy} onOk={submit} onCancel={onClose}><Failed error={error} />
    <Form form={form} layout="vertical" initialValues={{ impact: 'normal' }}>
      <Form.Item label="编号" field="event_id" extra="在拦截提示里" rules={[{ required: true, message: '请填写编号' }, { match: /^\s*[0-9a-f]{8,64}\s*$/, message: '编号是一串数字和小写字母' }]}><Input className="mono" /></Form.Item>
      <Form.Item label="影响" field="impact"><Radio.Group options={[{ value: 'high', label: '影响业务，4 小时内要处理' }, { value: 'normal', label: '有不便，24 小时内处理' }]} /></Form.Item>
      <Form.Item label="你在做什么，为什么觉得是误拦" field="note" rules={[{ required: true, minLength: 2, message: '请写一句说明' }]}><Input.TextArea maxLength={500} autoSize={{ minRows: 3 }} /></Form.Item></Form></Modal>
}

export function MyAppeals({ id }: { id: string }) {
  const { data, error, reload } = useData<any[]>('/api/appeals/mine', 15000), [open, setOpen] = useState(false)
  useEffect(() => { if (id) setOpen(true) }, [id])
  return <Card><Title extra={<Button onClick={() => setOpen(true)}>申诉误拦</Button>}>我的申诉</Title><Failed error={error} retry={reload} />
    <Table rowKey="id" data={data ?? []} loading={!data && !error} pagination={pages(10, true)} scroll={{ x: 640 }} noDataElement="请求被误拦时，用拦截提示里的编号在这里申诉。" columns={[{ title: '应用', dataIndex: 'app_id', width: 90 }, { title: '说明', dataIndex: 'note' }, { title: '状态', width: 140, render: (_, x: any) => <State x={x} /> }, { title: '答复', dataIndex: 'reply' }, { title: '时间', width: 150, render: (_, x: any) => <Time v={x.created_at} /> }]} />
    {open && <AskAppeal id={id} onClose={() => { setOpen(false); if (id) location.hash = '#/mine' }} onDone={reload} />}</Card>
}

function Settle({ x, onDone }: { x: any; onDone: () => void }) {
  const [form] = Form.useForm(), [error, setError] = useState(''), [busy, setBusy] = useState(false), action = Form.useWatch('action', form) ?? 'uphold', toast = useToast()
  async function submit() {
    let v: any
    try { v = await form.validate() } catch { return }
    setBusy(true); setError('')
    try { const r = await api(`/api/appeals/${x.id}/decision`, 'POST', { hours: 24, ...v, reply: v.reply.trim() }); toast(r.status === 'waiting' ? '已提交审批，通过后生效' : '已处理'); onDone(); if (r.status === 'adjust' && r.rule_id) location.hash = r.rule_id.startsWith('dlp.') ? '#/rules/dlp' : `#/rules/${r.rule_id}` } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return <Form form={form} layout="vertical" initialValues={{ action: 'uphold', hours: 24 }} style={{ marginTop: 20 }}><Failed error={error} />
    <Form.Item label="怎么处理" field="action"><Radio.Group direction="vertical" options={[{ value: 'allow', label: '临时放行：这条规则对他只记录不拦，到期自动恢复，要流程审批' }, { value: 'adjust', label: '转为策略调整：去改规则或加授权' }, { value: 'uphold', label: '维持拦截' }]} /></Form.Item>
    {action === 'allow' && <><Form.Item label="放行多少小时" field="hours"><InputNumber min={1} max={168} style={{ width: 160 }} /></Form.Item><Form.Item field="whole_app" triggerPropName="checked"><Checkbox>对整个应用放行，不只对他一个人</Checkbox></Form.Item></>}
    <Form.Item label="答复申诉人" field="reply" rules={[{ required: true, minLength: 2, message: '请写一句答复' }]}><Input.TextArea maxLength={500} autoSize={{ minRows: 2 }} /></Form.Item>
    <Button type="primary" loading={busy} onClick={submit}>{action === 'allow' ? '提交审批' : '确定'}</Button></Form>
}

export function Appeals({ user }: { user: User }) {
  const { data, error, reload } = useData<any>('/api/appeals', 10000), [sel, setSel] = useState(''), [asking, setAsking] = useState(false), ask = useAsk()
  if (!data) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</Card>
  const edit = may(user, 'appeals'), x = data.items.find((i: any) => i.id === sel), live = data.exemptions.filter((e: any) => !e.ended_at)
  return <><Failed error={error} retry={reload} />
    <Card><Title extra={<Button onClick={() => setAsking(true)}>代为申诉</Button>}>误拦申诉</Title>
      <Table rowKey="id" data={data.items} pagination={pages(15, true)} scroll={{ x: 860 }} noDataElement="还没有申诉。" onRow={openRow((r: any) => setSel(r.id))} columns={[{ title: '申诉人', dataIndex: 'user_name', width: 110 }, { title: '应用', width: 90, render: (_, r: any) => r.app_id || r.server }, { title: '规则', dataIndex: 'rule_name' }, { title: '说明', dataIndex: 'note' }, { title: '影响', dataIndex: 'impact_text', width: 90 }, { title: '状态', width: 140, render: (_, r: any) => <State x={r} /> }, { title: '剩余时间', width: 110, render: (_, r: any) => left(r.left_minutes) }]} /></Card>
    <Card><Title>正在放行的</Title>{live.length === 0 ? <Empty description="没有临时放行" /> : <Table rowKey="id" data={live} pagination={false} scroll={{ x: 640 }} columns={[{ title: '规则', dataIndex: 'rule_id', render: v => <span className="mono">{v}</span> }, { title: '应用', dataIndex: 'app_id' }, { title: '人员', dataIndex: 'user_id', render: v => v || '整个应用' }, { title: '到期', render: (_, e: any) => <Time v={e.until} /> }, { title: '', render: (_, e: any) => edit && <Button size="small" onClick={() => ask({ title: '提前结束放行', action: '结束', danger: true, needReason: false, done: '已结束，几秒内恢复拦截', impact: <p>{e.app_id} 会立即恢复按规则处理。</p>, run: async () => { await api(`/api/exemptions/${e.id}/end`, 'POST'); reload() } })}>提前结束</Button> }]} />}</Card>
    <Panel title="申诉详情" open={!!x} onClose={() => setSel('')}>{x && <><Facts rows={[['状态', <State x={x} />], ['申诉人', x.user_name], ['说明', x.note], ['规则', x.rule_id ? <Link href={x.rule_id.startsWith('dlp.') ? '#/rules/dlp' : `#/rules/${x.rule_id}`}>{x.rule_name}</Link> : '没有规则'], ['检查点', x.checkpoint], ['片段（已脱敏）', x.excerpt || '没有'], ['链路编号', <span className="mono">{x.trace_id}</span>], ['处理时限', <><Time v={x.due_at} />　{left(x.left_minutes)}</>], ...(x.reply ? [['答复', `${x.handled_by ?? ''}：${x.reply}`]] as any : [])]} />
      {edit && x.status === 'open' && (x.user_id === user.id ? <Alert type="info" style={{ marginTop: 16 }} content="这是你自己提的，要由别人处理。" /> : <Settle key={x.id} x={x} onDone={reload} />)}{x.status === 'waiting' && <Alert type="info" style={{ marginTop: 16 }} content={<>等流程审批。<Link href="#/rules/changes">去查看</Link></>} />}</>}</Panel>
    {asking && <AskAppeal onClose={() => setAsking(false)} onDone={reload} />}<Space /></>
}
