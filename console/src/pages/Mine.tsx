import { useState } from 'react'
import { api, useData } from '../api'
import { Dialog, Empty, Failed, Time, useAsk } from '../ui'

const STATE: Record<string, string> = { pending: '待确认', approved: '已同意，等待执行', rejected: '已拒绝', expired: '已超时，按拒绝处理', redeemed: '已同意并执行' }

export function Mine() {
  const { data, error, reload } = useData<any[]>('/api/confirmations/mine', 3000)
  const [proof, setProof] = useState<any>(null)
  const ask = useAsk()
  if (!data) return <Failed error={error} retry={reload} />
  const pending = data.filter(x => x.status === 'pending'), rest = data.filter(x => x.status !== 'pending')
  const decide = (x: any, approve: boolean) => ask({
    title: approve ? '同意执行' : '拒绝执行', action: approve ? '同意' : '拒绝', danger: approve, needReason: false, done: approve ? '已同意' : '已拒绝，操作不会执行',
    impact: <p>{approve ? `${x.agent_id} 会以你的名义执行 ${x.tool}，只能执行这一次，参数不能再改。` : `${x.agent_id} 不会执行 ${x.tool}。`}</p>,
    run: async () => { const r = await api(`/api/confirmations/${x.id}/decision`, 'POST', { approve }); if (approve) setProof({ id: x.id, token: r.token }); reload() },
  })
  return <>
    <header className="page"><h1>待我确认</h1></header><p className="muted">由你发起的任务里，需要你本人同意才会执行的操作。5 分钟内不处理按拒绝算。</p>
    <Failed error={error} retry={reload} />
    {pending.length === 0 && <Empty>现在没有需要你确认的操作。</Empty>}
    {pending.map(x => <article key={x.id} className="confirm"><h2>{x.agent_id} 要执行 <span className="mono">{x.server}/{x.tool}</span></h2>
      <p>{x.reason}</p><dl>{Object.entries(x.key_params ?? {}).map(([k, v]) => <div key={k}><dt>{k}</dt><dd className="mono">{String(v)}</dd></div>)}<div><dt>截止</dt><dd><Time v={x.expires_at} /></dd></div></dl>
      <div className="acts"><button onClick={() => decide(x, false)}>拒绝</button><button className="primary" onClick={() => decide(x, true)}>同意</button></div></article>)}
    {rest.length > 0 && <section><h2>最近处理过的</h2><ul className="plain">{rest.map(x => <li key={x.id}><span className="mono">{x.server}/{x.tool}</span> {STATE[x.status]} <Time v={x.decided_at ?? x.expires_at} /></li>)}</ul></section>}
    {proof && <Dialog title="已同意" onClose={() => setProof(null)}><p>接入业务 SDK 的应用会自动带凭证重试。没有接入时，把下面这段放进重试请求的 <code>_meta</code>：</p>
      <pre>{JSON.stringify({ 'aigs/confirmation': proof }, null, 2)}</pre><footer><button className="primary" onClick={() => setProof(null)}>关闭</button></footer></Dialog>}
  </>
}
