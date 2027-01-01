import { useState } from 'react'
import { type User, api, can, useData } from '../api'
import { CHECKPOINTS, Effect, Failed, Mode, Row, Severity, Table, Tabs, Time, Trace, useAsk, useToast } from '../ui'

const STATES: [string, string][] = [['open', '未处理'], ['reviewing', '研判中'], ['attack', '确认为攻击'], ['false_positive', '确认为误拦'], ['closed', '已关闭']]
const DO: Record<string, string> = { allow_log: '放行并记录', review: '人工研判', block: '拦截' }
const EFFECT_OF: Record<string, string> = { allow_log: '告警关闭，不再提示这一次。', review: '告警移到“研判中”，等查清楚再下结论。', block: '告警记为确认的攻击。' }
const FACTOR: [string, string][] = [['system', '目标系统'], ['data', '携带的数据'], ['ability', 'Agent 能做什么'], ['who', '发起方']]
const LEVEL = ['低', '中', '高']

export function Alerts({ user, arg }: { user: User; arg: string }) {
  const [tab, setTab] = useState('open')
  const [pick, setPick] = useState<Set<string>>(new Set())
  const { data, error, reload } = useData<any[]>('/api/alerts', 5000)
  const ask = useAsk(), toast = useToast()
  const [problem, setProblem] = useState('')
  const sel = data?.find(a => a.id === arg)
  const trace = useData<any[]>(sel?.trace_id ? `/api/traces/${sel.trace_id}` : null)
  const full = can(user, 'secadmin'), handle = can(user, 'operator', 'secadmin')
  if (!data) return <Failed error={error} retry={reload} />
  const rows = data.filter(a => a.status === tab), live = tab === 'open' || tab === 'reviewing'
  const allowed = (a: any) => handle && live && (full || a.risk !== 'high')
  const act = (ids: string[], handling: string, title: string, impact: string) => ask({ title, action: title, done: `已处理 ${ids.length} 条`, needReason: handling !== '', impact: <p>{impact}{' '}这里只记录对告警的处理，已经放行或拦截的请求不会改变。</p>,
    run: async note => { await api('/api/alerts/handle', 'POST', { ids, handling, note }); setPick(new Set()); reload() } })
  const save = async (handling: string) => { setProblem(''); try { const r = await api(`/api/alerts/${sel.id}/rule`, 'POST', { handling }); toast(r.hint); location.hash = `#/rules/bench/${r.rule_id}@${r.version}` } catch (e) { setProblem((e as Error).message) } }
  const chosen = rows.filter(a => pick.has(a.id) && allowed(a))
  return <>
    <header className="page"><h1>事件</h1>{chosen.length > 0 && <button className="primary" onClick={() => act(chosen.map(a => a.id), '', `采纳 ${chosen.length} 条建议`, `按各自的建议处理：${Object.keys(DO).map(k => [DO[k], chosen.filter(a => a.suggestion === k).length] as const).filter(x => x[1]).map(x => `${x[0]} ${x[1]} 条`).join('，')}。`)}>采纳选中的 {chosen.length} 条建议</button>}</header>
    <Tabs value={tab} onChange={t => { setTab(t); setPick(new Set()) }} items={STATES.map(([k, l]) => [k, l, k === 'open' || k === 'reviewing' ? data.filter(a => a.status === k).length : undefined])} />
    <Failed error={error} retry={reload} />
    <div className={sel ? 'split' : ''}>
      <Table head={[...(handle && live ? [''] : []), '风险', '事件', '建议', '发起方', '结果', '次数', '最近']} empty={tab === 'open' ? '没有未处理的告警。策略在观察模式时只记录不告警，可到“策略”里看观察命中数。' : '没有这个状态的告警。'}>{rows.map(a =>
        <Row key={a.id} active={a.id === arg} onOpen={() => { location.hash = `#/alerts/${a.id}` }}>
          {handle && live && <td onClick={e => e.stopPropagation()}>{allowed(a) && <input type="checkbox" aria-label={`选中 ${a.title}`} checked={pick.has(a.id)} onChange={e => { const s = new Set(pick); e.target.checked ? s.add(a.id) : s.delete(a.id); setPick(s) }} />}</td>}
          <td><Severity v={a.risk} /></td><td><strong>{a.title}</strong><p className="mono">{[a.server, a.tool].filter(Boolean).join('/') || a.checkpoint}</p></td><td>{a.handling ? DO[a.handling] : DO[a.suggestion]}</td>
          <td>{a.user_name || a.agent_id || a.app_id || <span className="muted">身份不明</span>}{a.user_name && a.agent_id && <p className="muted">经 {a.agent_id}</p>}{(a.user_name || a.agent_id) && a.app_id && <p className="muted">{a.app_id}</p>}</td>
          <td><Effect v={a.effect} /></td><td className="num">{a.count}</td><td><Time v={a.last_ts} /></td></Row>)}</Table>
      {sel && <aside aria-label="告警详情"><header><h2>{sel.title}</h2><a className="close" href="#/alerts" aria-label="关闭详情">×</a></header>
        <div className={`advice risk-${sel.risk}`}><p><Severity v={sel.risk} /> 建议<strong>{DO[sel.suggestion]}</strong></p><p>{sel.risk_reason}。</p>
          {sel.covered_by && <p className="muted">已按策略「{sel.covered_by}」执行。</p>}
          <details><summary>四个因素</summary><dl className="facts">{FACTOR.map(([k, l]) => <div key={k}><dt>{l}</dt><dd>{LEVEL[sel.factors[k].score]}，{sel.factors[k].text}</dd></div>)}</dl></details>
          {sel.history?.times > 0 && <p className={sel.history.write_to_policy ? 'amber' : 'muted'}>同类告警有 {sel.history.times} 次被改成“{DO[sel.history.changed_to]}”。{sel.history.write_to_policy && '建议写进策略，不用每次手工处理。'}</p>}
          {allowed(sel) && <div className="acts"><button className="primary" onClick={() => act([sel.id], '', '采纳建议', EFFECT_OF[sel.suggestion])}>采纳建议</button>
            {Object.keys(DO).filter(k => k !== sel.suggestion && !(k === 'review' && sel.status === 'reviewing')).map(k => <button key={k} onClick={() => act([sel.id], k, `改为${DO[k]}`, EFFECT_OF[k])}>改为{DO[k]}</button>)}</div>}
          {handle && !full && sel.risk === 'high' && live && <p className="muted">高风险告警由安全管理员处理。</p>}</div>
        {handle && sel.rule_id && (sel.draft_rule ? <p>已生成规则草稿：<a href={`#/rules/${sel.draft_rule}`}>{sel.draft_rule}</a></p> : <div><h3>存为规则</h3><p className="muted">以后同类情况自动处理。只生成草稿，照样要测试和审批。</p><div className="acts"><button onClick={() => save('allow_log')}>以后放行</button><button onClick={() => save('block')}>以后拦截</button><a href={`#/rules/${sel.rule_id}`}>查看命中的规则</a></div></div>)}
        <Failed error={problem} />
        <p>{CHECKPOINTS.find(c => c[0] === sel.checkpoint)?.[1]}，当前模式 {sel.mode ? <Mode v={sel.mode} /> : '不受模式影响'}，共 {sel.count} 次，首次 <Time v={sel.first_ts} /></p>
        {sel.handled_by && <p>{STATES.find(s => s[0] === sel.status)?.[1]}，{sel.handled_by}{sel.note && `：${sel.note}`}</p>}
        <h3>最近一次的完整链路</h3><p className="mono muted">{sel.trace_id}</p>
        <Failed error={trace.error} />{trace.data && <Trace rows={trace.data} />}</aside>}
    </div>
  </>
}
