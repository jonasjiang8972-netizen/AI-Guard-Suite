import { type User, api, can, useData } from '../api'
import { CHECKPOINTS, Effect, Failed, Mode, Row, Severity, Table, Tabs, Time, Trace, useAsk } from '../ui'
import { useState } from 'react'

const STATES: [string, string][] = [['open', '未处理'], ['attack', '确认为攻击'], ['false_positive', '确认为误拦'], ['closed', '已关闭']]

export function Alerts({ user, arg }: { user: User; arg: string }) {
  const [tab, setTab] = useState('open')
  const { data, error, reload } = useData<any[]>('/api/alerts', 5000)
  const ask = useAsk()
  const sel = data?.find(a => a.id === arg)
  const trace = useData<any[]>(sel?.trace_id ? `/api/traces/${sel.trace_id}` : null)
  const handle = can(user, 'operator', 'secadmin')
  if (!data) return <Failed error={error} retry={reload} />
  const rows = data.filter(a => a.status === tab)
  const mark = (status: string, title: string, impact: string) => ask({ title, action: title, done: '已处理', impact: <p>{impact}</p>, run: async note => { await api(`/api/alerts/${sel.id}`, 'PATCH', { status, note }); reload() } })
  return <>
    <header className="page"><h1>事件</h1></header>
    <Tabs value={tab} onChange={setTab} items={STATES.map(([k, l]) => [k, l, k === 'open' ? data.filter(a => a.status === k).length : undefined])} />
    <Failed error={error} retry={reload} />
    <div className={sel ? 'split' : ''}>
      <Table head={['等级', '事件', '检查点', '发起方', '结果', '次数', '最近']} empty={tab === 'open' ? '没有未处理的告警。策略在观察模式时只记录不告警，可到“策略”里看观察命中数。' : '没有这个状态的告警。'}>{rows.map(a =>
        <Row key={a.id} active={a.id === arg} onOpen={() => { location.hash = `#/alerts/${a.id}` }}>
          <td><Severity v={a.severity} /></td><td><strong>{a.title}</strong>{a.server && <p className="mono">{[a.server, a.tool].filter(Boolean).join('/')}</p>}</td>
          <td>{a.checkpoint}</td><td>{a.user_name || a.agent_id || a.app_id || <span className="muted">身份不明</span>}{a.user_name && a.agent_id && <p className="muted">经 {a.agent_id}</p>}{(a.user_name || a.agent_id) && a.app_id && <p className="muted">{a.app_id}</p>}</td>
          <td><Effect v={a.effect} /></td><td className="num">{a.count}</td><td><Time v={a.last_ts} /></td></Row>)}</Table>
      {sel && <aside aria-label="告警详情"><header><h2>{sel.title}</h2><a className="close" href="#/alerts" aria-label="关闭详情">×</a></header>
        <p>{CHECKPOINTS.find(c => c[0] === sel.checkpoint)?.[1]}，当前模式 {sel.mode ? <Mode v={sel.mode} /> : '不受模式影响'}，共 {sel.count} 次，首次 <Time v={sel.first_ts} /></p>
        {sel.handled_by && <p>{STATES.find(s => s[0] === sel.status)?.[1]}，{sel.handled_by}：{sel.note}</p>}
        {handle && sel.status === 'open' && <div className="acts">
          <button onClick={() => mark('attack', '确认为攻击', '记录处理结论。需要封禁服务或冻结 Agent 时，请安全管理员到“资产”里操作。')}>确认为攻击</button>
          <button onClick={() => mark('false_positive', '确认为误拦', '计入这条规则的误拦数，供安全管理员调整策略时参考。')}>确认为误拦</button>
          <button onClick={() => mark('closed', '关闭告警', '告警移到已关闭，同类情况再次出现会生成新告警。')}>关闭</button>
          {sel.rule_id && <a href={`#/rules/${sel.rule_id}`}>查看规则</a>}</div>}
        <h3>最近一次的完整链路</h3><p className="mono muted">{sel.trace_id}</p>
        <Failed error={trace.error} />{trace.data && <Trace rows={trace.data} />}</aside>}
    </div>
  </>
}
