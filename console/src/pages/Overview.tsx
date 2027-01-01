import { useData } from '../api'
import { CHECKPOINTS, Failed, Mode, Table, Time } from '../ui'

const TEMPLATE: Record<string, string> = { external: '对外服务', internal: '内部办公', dev: '研发', saas: 'SaaS 内置' }
const COMPONENT: Record<string, string> = { 'ai-gateway': 'AI 网关', 'mcp-gateway': 'MCP 网关' }

export function Overview() {
  const { data: d, error, at, reload } = useData('/api/overview', 15000)
  if (!d) return <Failed error={error} retry={reload} />
  const sum = (c: string, f: (r: any) => boolean) => d.series.filter((r: any) => r.checkpoint === c && f(r)).reduce((n: number, r: any) => n + r.n, 0)
  const days = [...new Set<string>(d.series.map((r: any) => r.d))].sort()
  const todo = [
    ['未处理的告警', d.open_alerts, '#/alerts'], ['待审批的策略变更', d.pending_changes, '#/rules/changes'],
    ['待登记的资产', d.new_assets, '#/assets/discovered'], ['待复审的 MCP 工具', d.pending_tools, '#/assets/servers'],
  ] as const
  const stale = d.components.filter((c: any) => Date.now() - +new Date(c.ts) > 60_000)
  return <>
    <header className="page"><h1>总览</h1><p className="muted">{at && `数据更新于 ${at.toLocaleTimeString('zh-CN', { hour12: false })}`}</p></header>
    <Failed error={error && `刷新失败，下面是旧数据：${error}`} retry={reload} />
    {stale.length > 0 && <p className="warn" role="alert">{stale.map((c: any) => COMPONENT[c.component] ?? c.component).join('、')} 超过 1 分钟没有联系控制面。网关会继续按本地策略工作，但新策略暂时下发不到。</p>}
    {d.siem === false && <p className="warn" role="alert">SIEM 转发中断，正在重试。事件保留在审计里，恢复后会补发。</p>}

    <ul className="todo">{todo.map(([label, n, href]) => <li key={label}><a href={href} className={n ? 'has' : ''}><b>{n}</b>{label}</a></li>)}</ul>

    <section><h2>近 7 天，每个检查点发生了什么</h2>
      <ol className="track">{CHECKPOINTS.map(([c, label]) => {
        const total = sum(c, () => true), stop = sum(c, r => r.effect === 'blocked' || r.effect === 'fail_closed'), edit = sum(c, r => r.effect === 'modified')
        const would = sum(c, r => r.effect === 'passed' && r.decision !== 'allow'), open = sum(c, r => r.effect === 'fail_open')
        return <li key={c} className={stop ? 'stopped' : edit || would ? 'touched' : ''}>
          <span className="node" aria-hidden>{c}</span><strong>{label}</strong>
          {total ? <dl><div><dt>{c === 'C0' ? '发现问题' : '经过'}</dt><dd>{total}</dd></div>{stop > 0 && <div className="bad"><dt>拦截</dt><dd>{stop}</dd></div>}
            {edit > 0 && <div><dt>改写</dt><dd>{edit}</dd></div>}{would > 0 && <div><dt>观察命中</dt><dd>{would}</dd></div>}
            {open > 0 && <div className="amber"><dt>未检测放行</dt><dd>{open}</dd></div>}</dl> : <p className="muted">{c === 'C0' ? '没有准入问题' : '没有流量'}</p>}
        </li>
      })}</ol>
      {days.length > 1 && <Table head={['日期', ...CHECKPOINTS.map(c => `${c[0]} 命中`)]} empty="">{days.map(day =>
        <tr key={day}><td>{day}</td>{CHECKPOINTS.map(([c]) => <td key={c} className="num">{d.series.filter((r: any) => r.d === day && r.checkpoint === c && r.decision !== 'allow').reduce((n: number, r: any) => n + r.n, 0)}</td>)}</tr>)}</Table>}
      <p className="muted">检测时延 P95：{d.latency_p95 == null ? '还没有数据' : `${d.latency_p95} 毫秒`}（目标 150 毫秒以内）。C5 是审计本身，所有判定都写入审计。</p>
    </section>

    <section><h2>应用接入</h2>
      <Table head={['应用', '类型', '输入策略', '输出策略', '检测故障时', '最近一次调用']} empty="还没有登记应用。到“资产”里新建第一个应用。">{d.apps.map((a: any) =>
        <tr key={a.id}><td><strong>{a.id}</strong> {a.name}</td><td>{TEMPLATE[a.template]}</td>
          {a.upstream_base_url ? <><td><Mode v={d.app_modes[a.id].C1} /></td><td><Mode v={d.app_modes[a.id].C4} /></td><td>{a.on_failure === 'open' ? '放行并记录' : '拒绝'}</td></>
            : <td colSpan={3} className="muted">模型调用没有接到 AI 网关</td>}<td>{d.last_by_app[a.id] ? <Time v={d.last_by_app[a.id]} /> : <span className="muted">没有流量</span>}</td></tr>)}</Table>
    </section>

    <section><h2>组件</h2>
      <Table head={['组件', '最近联系', '策略版本']} empty="还没有网关连上控制面。">{d.components.map((c: any) =>
        <tr key={c.component}><td>{COMPONENT[c.component] ?? c.component}</td><td><Time v={c.ts} /></td>
          <td>{c.revision}{c.revision !== d.revision && <span className="amber">，最新为 {d.revision}</span>}</td></tr>)}</Table>
    </section>
  </>
}
