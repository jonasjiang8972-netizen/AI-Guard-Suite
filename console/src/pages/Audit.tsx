import { useState } from 'react'
import { type User, api, can, download, useData } from '../api'
import { CHECKPOINTS, DECISION, EFFECT, Effect, Failed, Mode, PATHS, Row, Table, Tabs, Time, Trace, useToast } from '../ui'

const FIELDS: [string, string][] = [['user_id', '用户编号'], ['agent_id', 'Agent'], ['app_id', '应用'], ['server', 'MCP 服务'], ['tool', '工具'], ['trace_id', '链路编号']]

export function Audit({ user, arg }: { user: User; arg: string }) {
  const auditor = can(user, 'auditor')
  const [tab, setTab] = useState('checkpoint')
  const [query, setQuery] = useState('')
  const [pages, setPages] = useState<number[]>([])
  const [error, setError] = useState(''), [chain, setChain] = useState<any>(null)
  const toast = useToast()
  const before = pages[pages.length - 1] ?? 0
  const list = useData(`/api/events?event_type=${tab}&limit=50${before ? `&before=${before}` : ''}${query}`, before ? 0 : 5000)
  const trace = useData<any[]>(arg ? `/api/traces/${arg}` : null)
  const search = (f: FormData) => {
    const q = new URLSearchParams()
    for (const [k, v] of f) if (String(v).trim()) q.set(k, k === 'start' || k === 'end' ? new Date(String(v)).toISOString() : String(v).trim())
    setPages([]); setQuery(q.size ? `&${q}` : '')
  }
  const items: any[] = list.data?.items ?? []
  return <>
    <header className="page"><h1>审计</h1>
      {can(user, 'auditor', 'secadmin') && <><button onClick={async () => { setError(''); try { setChain(await api('/api/audit/verify')) } catch (e) { setError((e as Error).message) } }}>校验完整性</button>
        <button onClick={() => download(`/api/events.csv?${query.slice(1)}`, 'audit.csv').then(() => toast('已导出，内容已脱敏')).catch(e => setError(e.message))}>导出 CSV</button></>}</header>
    {auditor && <Tabs value={tab} onChange={t => { setTab(t); setPages([]); setQuery('') }} items={[['checkpoint', '检查点记录'], ['confirmation', '操作确认'], ['admin', '管理员操作']]} />}
    {chain && (chain.ok ? <p className="good" role="status">完整，{chain.checked} 条记录没有被改动或删除。</p> : <p className="failed" role="alert">第 {chain.broken_at} 条附近的记录被改动或删除过，请立即保全数据库并排查。</p>)}
    {tab === 'checkpoint' && <form className="filters" onSubmit={e => { e.preventDefault(); search(new FormData(e.currentTarget)) }}>
      {FIELDS.map(([k, l]) => <label key={k}>{l}<input name={k} /></label>)}
      <label>检查点<select name="checkpoint"><option value="">全部</option>{CHECKPOINTS.map(([c, l]) => <option key={c} value={c}>{c} {l}</option>)}</select></label>
      <label>判定<select name="decision"><option value="">全部</option>{Object.entries(DECISION).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
      <label>实际结果<select name="effect"><option value="">全部</option>{Object.entries(EFFECT).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
      <label>从<input type="datetime-local" name="start" /></label><label>到<input type="datetime-local" name="end" /></label>
      <div className="acts"><button type="reset" onClick={() => { setQuery(''); setPages([]) }}>清空</button><button className="primary">查询</button></div></form>}
    <Failed error={error || list.error} retry={list.reload} />
    {list.data && <p className="muted">共 {list.data.total} 条</p>}
    <div className={arg ? 'split' : ''}>
      {tab === 'admin' ? <Table head={['时间', '操作人', '操作', '对象', '说明']} empty="没有记录。">{items.map(e => <tr key={e.seq}><td><Time v={e.ts} /></td><td>{e.user_name}</td><td className="mono">{e.action}</td><td className="mono">{e.target}</td><td>{e.detail}</td></tr>)}</Table>
        : <Table head={['时间', '检查点', '谁', '调用', '判定', '实际结果', '规则']} empty={query ? '没有符合条件的记录，试试放宽条件。' : '还没有调用经过网关。应用接入后，每次调用都会出现在这里。'}>{items.map(e =>
          <Row key={e.seq} active={e.trace_id === arg} onOpen={() => { location.hash = `#/audit/${e.trace_id}` }}><td><Time v={e.ts} /></td><td>{e.checkpoint}</td>
            <td>{e.user_name || e.agent_id || e.app_id || '身份不明'}<p className="muted">{PATHS[e.identity_path]}{e.user_name && e.agent_id ? `，经 ${e.agent_id}` : ''}</p></td>
            <td className="mono">{e.tool ? `${e.server}/${e.tool}` : e.server || e.model}</td><td>{DECISION[e.decision]}</td><td><Effect v={e.effect} /></td><td>{e.rule_name} <Mode v={e.hits?.length ? e.mode : undefined} /></td></Row>)}</Table>}
      {arg && <aside aria-label="链路详情"><header><h2>完整链路</h2><a className="close" href="#/audit" aria-label="关闭详情">×</a></header><p className="mono muted">{arg}</p><Failed error={trace.error} />{trace.data && <Trace rows={trace.data} />}</aside>}
    </div>
    {(before > 0 || items.length === 50) && <nav className="pager" aria-label="翻页"><button disabled={!before} onClick={() => setPages(pages.slice(0, -1))}>上一页</button><button disabled={items.length < 50} onClick={() => setPages([...pages, items[items.length - 1].seq])}>下一页</button></nav>}
  </>
}
