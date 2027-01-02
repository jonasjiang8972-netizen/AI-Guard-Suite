import { Alert, Button, Card, Collapse, Link, Radio, Skeleton, Space, Table, Typography } from '@arco-design/web-react'
import { useState } from 'react'
import { type User, api, can, may, useData } from '../api'
import { CHECKPOINTS, EFFECT, Effect, Facts, Failed, Mode, Panel, SEVERITY, Search, type SearchField, Severity, Time, Title, Trace, match, openRow, pages, useAsk, useToast } from '../ui'

const STATES: [string, string][] = [['open', '未处理'], ['reviewing', '研判中'], ['attack', '确认为攻击'], ['false_positive', '确认为误拦'], ['closed', '已关闭']]
const DO: Record<string, string> = { allow_log: '放行并记录', review: '人工研判', block: '拦截' }
const EFFECT_OF: Record<string, string> = { allow_log: '告警关闭，不再提示这一次。', review: '告警移到“研判中”，等查清楚再下结论。', block: '告警记为确认的攻击。' }
const FACTOR: [string, string][] = [['system', '目标系统'], ['data', '携带的数据'], ['ability', 'Agent 能做什么'], ['who', '发起方']]
// 身份和凭据的提醒：要去“身份与令牌”里处理，不是放行或拦截的问题
const isNotice = (a: any) => a.signature?.startsWith('identity|')
const where = (a: any) => a.agent_id?.startsWith('app:') ? '#/assets/apps' : `#/assets/identity/${/凭据/.test(a.title) ? 'credentials' : /密钥/.test(a.title) ? 'secrets' : 'agents'}`
const LEVEL = ['低', '中', '高']
const FIELDS: SearchField[] = [['title', '告警'], ['user_name|agent_id|app_id', '发起方'], ['server|tool', '服务或工具'], ['risk', '风险', SEVERITY], ['effect', '实际结果', EFFECT], ['checkpoint', '检查点', Object.fromEntries(CHECKPOINTS.map(([c, l]) => [c, `${c} ${l}`]))]]

export function Alerts({ user, arg }: { user: User; arg: string }) {
  const [tab, setTab] = useState('open'), [pick, setPick] = useState<string[]>([]), [q, setQ] = useState<any>({}), [problem, setProblem] = useState('')
  const { data, error, reload } = useData<any[]>('/api/alerts', 5000)
  const ask = useAsk(), toast = useToast()
  const sel = data?.find(a => a.id === arg)
  const trace = useData<any[]>(sel?.trace_id ? `/api/traces/${sel.trace_id}` : null)
  const full = can(user, 'secadmin'), handle = may(user, 'alerts')
  if (!data) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const rows = data.filter(a => a.status === tab && match(a, q, FIELDS)), live = tab === 'open' || tab === 'reviewing'
  const allowed = (a: any) => handle && ['open', 'reviewing'].includes(a.status) && (full || a.risk !== 'high')
  const act = (ids: string[], handling: string, title: string, impact: string) => ask({ title, action: title, done: `已处理 ${ids.length} 条`, needReason: handling !== '', impact: <p>{impact}{' '}这里只记录对告警的处理，已经放行或拦截的请求不会改变。</p>,
    run: async note => { await api('/api/alerts/handle', 'POST', { ids, handling, note }); setPick([]); reload() } })
  const save = async (handling: string) => { setProblem(''); try { const r = await api(`/api/alerts/${sel.id}/rule`, 'POST', { handling }); toast(r.hint); location.hash = `#/rules/bench/${r.rule_id}@${r.version}` } catch (e) { setProblem((e as Error).message) } }
  const chosen = rows.filter(a => pick.includes(a.id) && allowed(a) && !isNotice(a))
  return <Card><Title>告警</Title><Search fields={FIELDS} onSearch={v => { setQ(v); setPick([]) }} />
    <div className="toolbar"><Radio.Group type="button" value={tab} onChange={t => { setTab(t); setPick([]) }} options={STATES.map(([value, l]) => ({ value, label: value === 'open' || value === 'reviewing' ? `${l} ${data.filter(a => a.status === value).length}` : l }))} />
      {handle && live && <Button type="primary" disabled={!chosen.length} onClick={() => act(chosen.map(a => a.id), '', `采纳 ${chosen.length} 条建议`, `按各自的建议处理：${Object.keys(DO).map(k => [DO[k], chosen.filter(a => a.suggestion === k).length] as const).filter(x => x[1]).map(x => `${x[0]} ${x[1]} 条`).join('，')}。`)}>{chosen.length ? `采纳选中的 ${chosen.length} 条建议` : '采纳选中的建议'}</Button>}</div>
    <Failed error={error} retry={reload} />
    <Table rowKey="id" data={rows} pagination={pages()} scroll={{ x: 980 }} onRow={openRow(a => { location.hash = `#/alerts/${a.id}` })}
      rowSelection={handle && live ? { selectedRowKeys: pick, onChange: k => setPick(k as string[]), checkboxProps: a => ({ disabled: !allowed(a) || isNotice(a) }) } : undefined}
      noDataElement={Object.values(q).some(Boolean) ? '没有符合条件的告警，试试放宽条件。' : tab === 'open' ? '没有未处理的告警。策略在观察模式时只记录不告警，可到“策略”里看观察命中数。' : '没有这个状态的告警。'}
      columns={[{ title: '风险', dataIndex: 'risk', width: 80, render: v => <Severity v={v} />, sorter: (a: any, b: any) => 'lmh'.indexOf(a.risk[0]) - 'lmh'.indexOf(b.risk[0]) }, { title: '告警', render: (_, a: any) => <><strong>{a.title}</strong><div className="mono muted">{[a.server, a.tool].filter(Boolean).join('/') || a.checkpoint}</div></> },
        { title: live ? '建议' : '处理', width: 110, render: (_, a: any) => isNotice(a) ? '去处理' : a.handling ? DO[a.handling] : DO[a.suggestion] }, { title: '发起方', render: (_, a: any) => <>{a.user_name || a.agent_id || a.app_id || <span className="muted">身份不明</span>}{(a.user_name || a.agent_id) && <div className="muted">{[a.user_name && a.agent_id && `经 ${a.agent_id}`, a.app_id].filter(Boolean).join('，')}</div>}</> },
        { title: '实际结果', dataIndex: 'effect', width: 150, render: v => <Effect v={v} /> }, { title: '次数', dataIndex: 'count', width: 80, sorter: (a: any, b: any) => a.count - b.count }, { title: '最近', dataIndex: 'last_ts', width: 140, render: v => <Time v={v} /> }]} />
    <Panel title={sel?.title} open={!!sel} onClose={() => { setProblem(''); location.hash = '#/alerts' }}>{sel && <div className="stack">
      <Alert type={sel.risk === 'high' ? 'error' : sel.risk === 'medium' ? 'warning' : 'info'} title={isNotice(sel) ? '需要处理' : `${SEVERITY[sel.risk]}风险，建议${DO[sel.suggestion]}`} content={<>{sel.risk_reason}。{sel.covered_by && <p>已按策略「{sel.covered_by}」执行。</p>}{sel.history?.times > 0 && <p>同类告警有 {sel.history.times} 次被改成“{DO[sel.history.changed_to]}”。{sel.history.write_to_policy && '建议写进策略，不用每次手工处理。'}</p>}</>} />
      {isNotice(sel) && <Space wrap><Button type="primary" href={where(sel)}>去处理</Button>{allowed(sel) && <Button onClick={() => act([sel.id], 'allow_log', '关闭这条提醒', '只关闭提醒，不改变身份或凭据的状态。')}>关闭提醒</Button>}</Space>}
      {!isNotice(sel) && allowed(sel) && <Space wrap><Button type="primary" onClick={() => act([sel.id], '', '采纳建议', EFFECT_OF[sel.suggestion])}>采纳建议</Button>{Object.keys(DO).filter(k => k !== sel.suggestion && !(k === 'review' && sel.status === 'reviewing')).map(k => <Button key={k} onClick={() => act([sel.id], k, `改为${DO[k]}`, EFFECT_OF[k])}>改为{DO[k]}</Button>)}</Space>}
      {handle && !full && sel.risk === 'high' && ['open', 'reviewing'].includes(sel.status) && <p className="muted">高风险告警由安全管理员处理。</p>}
      {!isNotice(sel) && <Collapse bordered={false}><Collapse.Item name="f" header="风险是怎么判定的"><Facts rows={FACTOR.map(([k, l]) => [l, `${LEVEL[sel.factors[k].score]}，${sel.factors[k].text}`])} /></Collapse.Item></Collapse>}
      <Facts rows={[...(isNotice(sel) ? [['对象', sel.agent_id]] : [['检查点', `${sel.checkpoint} ${CHECKPOINTS.find(c => c[0] === sel.checkpoint)?.[1] ?? ''}`], ['当前模式', sel.mode ? <Mode v={sel.mode} /> : '不受模式影响']]) as [string, any][], ['次数', `${sel.count} 次`], ['首次', <Time v={sel.first_ts} />], ...(sel.incident_id ? [['所属事件', <Link href={`#/alerts/incidents/${sel.incident_id}`}>查看事件，一起处置</Link>]] : []) as [string, any][], ...(sel.handled_by ? [['处理', `${STATES.find(s => s[0] === sel.status)?.[1]}，${sel.handled_by}${sel.note ? `：${sel.note}` : ''}`]] : []) as [string, any][]]} />
      {handle && user.modules.suggest && sel.rule_id && (sel.draft_rule ? <p>已生成规则草稿：<Link href={`#/rules/${sel.draft_rule}`}>{sel.draft_rule}</Link></p> : <div><Typography.Title heading={6}>存为规则</Typography.Title><p className="muted" style={{ marginBottom: 8 }}>以后同类情况自动处理。只生成草稿，照样要测试和审批。</p><Space wrap><Button onClick={() => save('allow_log')}>以后放行</Button><Button onClick={() => save('block')}>以后拦截</Button><Link href={`#/rules/${sel.rule_id}`}>查看命中的规则</Link></Space></div>)}
      <Failed error={problem} />
      {sel.trace_id && <div><Typography.Title heading={6}>最近一次的完整链路</Typography.Title><p className="mono muted" style={{ marginBottom: 16 }}>{sel.trace_id}</p><Failed error={trace.error} />{trace.data && <Trace rows={trace.data} />}</div>}</div>}</Panel></Card>
}
