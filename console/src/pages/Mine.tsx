import { Alert, Button, Card, Empty, Modal, Skeleton, Space, Table } from '@arco-design/web-react'
import { useState } from 'react'
import { api, useData } from '../api'
import { MyAppeals } from './Appeals'
import { Facts, Failed, Time, Title, pages, useAsk } from '../ui'

const STATE: Record<string, string> = { pending: '待确认', approved: '已同意，等待执行', rejected: '已拒绝', expired: '已超时，按拒绝处理', redeemed: '已同意并执行' }

export function Mine({ arg = '' }: { arg?: string }) {
  const { data, error, reload } = useData<any[]>('/api/confirmations/mine', 3000)
  const [proof, setProof] = useState<any>(null)
  const ask = useAsk()
  if (!data) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</Card>
  const pending = data.filter(x => x.status === 'pending')
  const decide = (x: any, approve: boolean) => ask({
    title: approve ? '同意执行' : '拒绝执行', action: approve ? '同意' : '拒绝', danger: approve, needReason: false, done: approve ? '已同意' : '已拒绝，操作不会执行',
    impact: <p>{approve ? `${x.agent_id} 会以你的名义执行 ${x.tool}，只能执行这一次，参数不能再改。` : `${x.agent_id} 不会执行 ${x.tool}。`}</p>,
    run: async () => { const r = await api(`/api/confirmations/${x.id}/decision`, 'POST', { approve }); if (approve) setProof({ id: x.id, token: r.token }); reload() },
  })
  return <><Failed error={error} retry={reload} />
    <Alert type="info" style={{ marginBottom: 16 }} content="由你发起的任务里，需要你本人同意才会执行的操作。5 分钟内不处理按拒绝算。" />
    {pending.length === 0 && <Card><Empty description="现在没有需要你确认的操作" /></Card>}
    {pending.map(x => <Card key={x.id}><Title extra={<Space><Button onClick={() => decide(x, false)}>拒绝</Button><Button type="primary" onClick={() => decide(x, true)}>同意</Button></Space>}>{x.agent_id} 要执行 {x.server}/{x.tool}</Title>
      <p style={{ marginBottom: 12 }}>{x.reason}</p><Facts rows={[...Object.entries(x.key_params ?? {}).map(([k, v]) => [k, <span className="mono">{String(v)}</span>] as [string, any]), ['截止', <Time v={x.expires_at} />]]} /></Card>)}
    <Card><Title>最近处理过的</Title><Table rowKey="id" data={data.filter(x => x.status !== 'pending')} pagination={pages(10, true)} scroll={{ x: 560 }} noDataElement="还没有处理过的操作。"
      columns={[{ title: 'Agent', dataIndex: 'agent_id' }, { title: '操作', render: (_, x: any) => <span className="mono">{x.server}/{x.tool}</span> }, { title: '结果', dataIndex: 'status', render: v => STATE[v] }, { title: '时间', render: (_, x: any) => <Time v={x.decided_at ?? x.expires_at} /> }]} /></Card>
    <MyAppeals id={/^[0-9a-f]{8,64}$/.test(arg) ? arg : ''} />
    <Modal title="已同意" visible={!!proof} onCancel={() => setProof(null)} footer={<Button type="primary" onClick={() => setProof(null)}>关闭</Button>}><p>接入业务 SDK 的应用会自动带凭证重试。没有接入时，把下面这段放进重试请求的 <code>_meta</code>：</p>
      <pre className="secret mono">{JSON.stringify({ 'aigs/confirmation': proof }, null, 2)}</pre></Modal></>
}
