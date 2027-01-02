import { Alert, Button, Card, Checkbox, Form, Input, InputNumber, Modal, Skeleton, Space, Table, Tag } from '@arco-design/web-react'
import { useState } from 'react'
import { type User, api, may, useData } from '../api'
import { Facts, Failed, Time, Title, pages, useAsk, useToast } from '../ui'

const COLOR: Record<string, string> = { pending: 'orange', active: 'green', rejected: 'gray', ended: 'gray', expired: 'gray' }
const left = (m: number | null) => m == null ? '' : m >= 60 ? `${Math.floor(m / 60)} 小时 ${m % 60} 分` : `${Math.max(m, 0)} 分钟`
const columns = (extra: any[] = []) => [{ title: '状态', width: 110, render: (_: any, g: any) => <Tag size="small" color={COLOR[g.status]}>{g.status_text}</Tag> }, { title: '能做什么', render: (_: any, g: any) => g.fn_text.join('、') }, { title: '原因', render: (_: any, g: any) => <>{g.reason}{g.ticket && <div className="muted">工单 {g.ticket}</div>}</> }, { title: '剩余', width: 120, render: (_: any, g: any) => left(g.left_minutes) }, { title: '续期', width: 80, render: (_: any, g: any) => `${g.renewals} 次` }, { title: '申请时间', width: 150, render: (_: any, g: any) => <Time v={g.created_at} /> }, ...extra]

/** 服务商人员自己的页面：申请、续期、交回。 */
export function VendorSelf() {
  const { data, error, reload } = useData<any>('/api/vendor/mine', 10000), [form] = Form.useForm(), [picked, setPicked] = useState<Record<string, string>>({}), [busy, setBusy] = useState(false), [failed, setFailed] = useState(''), [renewing, setRenewing] = useState(''), [more] = Form.useForm()
  const ask = useAsk(), toast = useToast()
  if (!data) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</Card>
  const now = data.items.find((g: any) => g.status === 'active'), wait = data.items.find((g: any) => g.status === 'pending')
  const set = (k: string, v: string | null) => setPicked(({ [k]: _, ...rest }) => v ? { ...rest, [k]: v } : rest)
  async function submit() {
    let v: any
    try { v = await form.validate() } catch { return }
    if (!Object.keys(picked).length) return setFailed('至少选一项')
    setBusy(true); setFailed('')
    try { await api('/api/vendor/requests', 'POST', { ...v, ticket: v.ticket ?? '', fns: picked }); toast('已提交，等客户审批'); setPicked({}); form.resetFields(); reload() } catch (e) { setFailed((e as Error).message) } finally { setBusy(false) }
  }
  return <><Failed error={error} retry={reload} />
    {now && <Card><Title extra={<Space>{now.can_renew && <Button onClick={() => setRenewing(now.id)}>申请续期（还能续 {now.renewals_left} 次）</Button>}<Button status="danger" onClick={() => ask({ title: '交回授权', action: '交回', danger: true, needReason: false, done: '已交回', impact: <p>立即失去全部权限，再用要重新申请。</p>, run: async () => { await api(`/api/vendor/grants/${now.id}/finish`, 'POST'); location.reload() } })}>用完了，交回</Button></Space>}>正在使用</Title>
      {now.warn && <Alert type="warning" style={{ marginBottom: 12 }} content={`还有 ${left(now.left_minutes)} 到期。${now.can_renew ? '没做完请申请续期。' : '没做完请在到期后重新申请，要客户再审批一次。'}`} />}{now.renewal && <Alert type="info" style={{ marginBottom: 12 }} content={`续期 ${now.renewal.hours} 小时的申请在等${now.renewal.step === 'approval' ? '流程审批' : '安全管理员批准'}。`} />}
      <Facts rows={[['能做什么', now.fn_text.join('、')], ['到期', <><Time v={now.expires_at} />（还有 {left(now.left_minutes)}）</>], ['提醒', '你查看和操作的每一项都会记进客户的审计。']]} /></Card>}
    {wait && <Alert type="info" style={{ marginBottom: 16 }} content={`申请已提交，等客户审批：${wait.fn_text.join('、')}，${wait.hours} 小时。`} />}
    {!now && !wait && <Card><Title>申请临时访问</Title><p className="muted" style={{ marginBottom: 16 }}>由客户审批，最长 {data.max_hours} 小时，到期自动收回。未脱敏的原文不在可申请的范围里。</p><Failed error={failed} />
      <Form form={form} layout="vertical" initialValues={{ hours: 4 }} style={{ maxWidth: 640 }}>
        <Form.Item label="要做什么" required>{data.fns.map((f: any) => <div key={f.id} style={{ marginBottom: 6 }}><Checkbox checked={f.id in picked} onChange={v => set(f.id, v ? 'view' : null)}>查看 {f.label}</Checkbox>{f.edit && <Checkbox checked={picked[f.id] === 'edit'} onChange={v => set(f.id, v ? 'edit' : 'view')}>也要修改</Checkbox>}</div>)}</Form.Item>
        <Form.Item label="多少小时" field="hours"><InputNumber min={1} max={data.max_hours} style={{ width: 160 }} /></Form.Item><Form.Item label="工单号" field="ticket"><Input maxLength={80} /></Form.Item>
        <Form.Item label="为什么需要" field="reason" rules={[{ required: true, minLength: 5, message: '请至少写 5 个字' }]}><Input.TextArea maxLength={500} autoSize={{ minRows: 2 }} /></Form.Item><Button type="primary" loading={busy} onClick={submit}>提交审批</Button></Form></Card>}
    <Card><Title>申请记录</Title><Table rowKey="id" data={data.items} pagination={pages(10, true)} scroll={{ x: 820 }} columns={columns()} noDataElement="还没有申请过。" /></Card>
    <Modal visible={!!renewing} title="申请续期" okText="提交" onCancel={() => setRenewing('')} onOk={async () => { try { const v = await more.validate(); await api(`/api/vendor/grants/${renewing}/renew`, 'POST', v); toast('已提交，先由安全管理员批准，再走流程审批'); setRenewing(''); reload() } catch (e) { if (e instanceof Error && e.message) toast(e.message, false) } }}>
      <Form form={more} layout="vertical" initialValues={{ hours: 2 }}><Form.Item label="再用多少小时" field="hours"><InputNumber min={1} max={data.max_hours} /></Form.Item><Form.Item label="原因" field="reason" rules={[{ required: true, minLength: 2, message: '请填写原因' }]}><Input.TextArea maxLength={500} /></Form.Item></Form></Modal></>
}

/** 客户这边：谁在用、做了什么、随时收回。 */
export function Vendors({ user }: { user: User }) {
  const { data, error, reload } = useData<any>('/api/vendor/grants', 10000), ask = useAsk(), edit = may(user, 'vendor'), renew = may(user, 'renewal')
  if (!data) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</Card>
  const act = (title: string, action: string, impact: string, path: string, body?: any, danger = false) => ask({ title, action, danger, needReason: false, done: '已处理', impact: <p>{impact}</p>, run: async () => { await api(path, 'POST', body); reload() } })
  return <><Failed error={error} retry={reload} /><Alert type="info" style={{ marginBottom: 16 }} content="服务商账号平时没有任何权限。每次由他们申请、你们审批，最长 8 小时，可以续期两次；每次续期先由安全管理员批准，再走一次流程审批。" />
    <Card><Title>临时授权</Title><Table rowKey="id" data={data.items} pagination={pages(10, true)} scroll={{ x: 980 }} noDataElement="服务商还没有申请过。" columns={[{ title: '人员', dataIndex: 'user_name', width: 100 }, ...columns([{ title: '', width: 220, render: (_: any, g: any) => edit && g.status === 'active' && <Space direction="vertical">{g.renewal?.step === 'approval' && <span className="muted">续 {g.renewal.hours} 小时，等流程审批</span>}{g.renewal?.step === 'secadmin' && !renew && <span className="muted">想续 {g.renewal.hours} 小时，等安全管理员批准</span>}{g.renewal?.step === 'secadmin' && renew && <Space><span>想续 {g.renewal.hours} 小时</span><Button size="mini" type="primary" onClick={() => act('批准续期', '批准', `${g.user_name} 想再用 ${g.renewal.hours} 小时。理由：${g.renewal.reason}。批准后转流程审批，通过了才延长。`, `/api/vendor/grants/${g.id}/renewal`, { approve: true })}>批准</Button><Button size="mini" onClick={() => act('不批准续期', '不批准', '原来的到期时间不变。', `/api/vendor/grants/${g.id}/renewal`, { approve: false })}>不批准</Button></Space>}<Button size="mini" status="danger" onClick={() => act('提前收回', '收回', `${g.user_name} 立即失去全部权限。`, `/api/vendor/grants/${g.id}/end`, undefined, true)}>提前收回</Button></Space> }])]} /></Card>
    <Card><Title>他们做了什么</Title><Table rowKey="id" data={data.trail} pagination={pages(15, true)} scroll={{ x: 640 }} noDataElement="还没有记录。" columns={[{ title: '时间', width: 150, render: (_, x: any) => <Time v={x.ts} /> }, { title: '人员', dataIndex: 'user_name', width: 100 }, { title: '内容', dataIndex: 'detail' }, { title: '授权', dataIndex: 'grant_id', width: 130, render: v => <span className="mono">{v}</span> }]} /></Card></>
}
