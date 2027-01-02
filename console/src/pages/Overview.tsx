import { Alert, Card, Divider, Grid, Skeleton, Table, Typography } from '@arco-design/web-react'
import { IconExclamationCircle, IconSafe, IconStamp, IconStorage } from '@arco-design/web-react/icon'
import { type User, useData, may } from '../api'
import { Trend } from '../Trend'
import { CHECKPOINTS, Failed, Mode, TIER, Time, Title } from '../ui'

const TEMPLATE: Record<string, string> = { external: '对外服务', internal: '内部办公', dev: '研发', saas: 'SaaS 内置' }
const COMPONENT: Record<string, string> = { 'ai-gateway': 'AI 网关', 'mcp-gateway': 'MCP 网关' }

export function Overview({ user }: { user: User }) {
  const { data: d, error, at, reload } = useData('/api/overview', 15000)
  if (!d) return <><Failed error={error} retry={reload} />{!error && <Card><Skeleton animation text={{ rows: 6 }} /></Card>}</>
  const sum = (c: string, f: (r: any) => boolean) => d.series.filter((r: any) => r.checkpoint === c && f(r)).reduce((n: number, r: any) => n + r.n, 0)
  const todo: [string, number, string, any][] = [['未处理的告警', d.open_alerts, '#/alerts', <IconExclamationCircle />], ['待审批的策略变更', d.pending_changes, '#/rules/changes', <IconStamp />], ['待登记的资产', d.new_assets, '#/assets/discovered', <IconStorage />], ...(d.unclaimed ? [['没有归属的资产', d.unclaimed, '#/assets/claims', <IconStorage />]] as any : []), ...(d.pending_apps && may(user, 'admission') ? [['待确认的应用改动', d.pending_apps, '#/assets/apps', <IconSafe />]] as any : []), ['待复审的 MCP 工具', d.pending_tools, '#/assets/servers', <IconSafe />]]
  const stale = d.components.filter((c: any) => Date.now() - +new Date(c.ts) > 60_000)
  const points = CHECKPOINTS.map(([c, l]) => ({ key: c, name: `${c} ${l}`, total: sum(c, () => true), stop: sum(c, r => r.effect === 'blocked' || r.effect === 'fail_closed'), edit: sum(c, r => r.effect === 'modified'), watch: sum(c, r => r.effect === 'passed' && r.decision !== 'allow'), open: sum(c, r => r.effect === 'fail_open') }))
  return <><Failed error={error && `刷新失败，下面是旧数据：${error}`} retry={reload} />
    {stale.length > 0 && <Alert type="warning" style={{ marginBottom: 16 }} content={`${stale.map((c: any) => COMPONENT[c.component] ?? c.component).join('、')} 超过 1 分钟没有联系控制面。网关会继续按本地策略工作，但新策略暂时下发不到。`} />}
    {d.siem === false && <Alert type="warning" style={{ marginBottom: 16 }} content="SIEM 转发中断，正在重试。事件保留在审计里，恢复后会补发。" />}
    <Card><Typography.Title heading={5}>你好，{user.name}</Typography.Title><Divider />
      <div className="stats">{todo.map(([l, n, href, icon]) => <a key={l} href={href}><span className="icon">{icon}</span><div><div className="label">{l}</div><div className="count num">{n}<small>项</small></div></div></a>)}</div>
      <Divider /><Title extra={<span className="muted">{at && `更新于 ${at.toLocaleTimeString('zh-CN', { hour12: false })}`}</span>}>近 7 天命中趋势</Title><Trend series={d.series} /></Card>
    <Card><Title>近 7 天各检查点</Title>
      <Table pagination={false} data={points} scroll={{ x: 640 }} columns={[{ title: '检查点', dataIndex: 'name' }, { title: '经过', dataIndex: 'total', render: (v, r: any) => r.key === 'C0' ? `${v}（只记录有问题的）` : v }, { title: '拦截', dataIndex: 'stop', render: v => v ? <span className="danger">{v}</span> : v }, { title: '改写', dataIndex: 'edit' }, { title: '观察命中', dataIndex: 'watch' }, { title: '未检测放行', dataIndex: 'open', render: v => v ? <span className="caution">{v}</span> : v }]} />
      <p className="muted" style={{ marginTop: 12 }}>检测时延 P95：{d.latency_p95 == null ? '还没有数据' : `${d.latency_p95} 毫秒`}（目标 150 毫秒以内）。C5 是审计本身，所有判定都写入审计。</p></Card>
    <Grid.Row gutter={16} style={{ marginTop: 16 }}><Grid.Col span={24} style={{ marginBottom: 16 }}><Card style={{ height: '100%' }}><Title>应用接入</Title>
      <Table rowKey="id" pagination={false} data={d.apps} scroll={{ x: 860 }} noDataElement="还没有登记应用。到“资产”里新建第一个应用。" columns={[{ title: '应用', width: 170, render: (_, a: any) => <><strong>{a.id}</strong> {a.name}</> }, { title: '类型', dataIndex: 'template', render: v => TEMPLATE[v] },
        { title: '输入策略', render: (_, a: any) => a.upstream_base_url ? <Mode v={d.app_modes[a.id].C1} /> : <span className="muted">未接 AI 网关</span> }, { title: '输出策略', render: (_, a: any) => a.upstream_base_url ? <Mode v={d.app_modes[a.id].C4} /> : <span className="muted">未接 AI 网关</span> },
        { title: '接入档位', width: 130, render: (_, a: any) => { const t = d.tiers[a.id]; return t ? Object.keys(TIER).filter(k => t[k]).map(k => <div key={k}>{TIER[k]} {t[k]} 个服务</div>) : <span className="muted">没有限定服务</span> } }, { title: '检测故障时', dataIndex: 'on_failure', render: (v, a: any) => a.upstream_base_url ? v === 'open' ? '放行并记录' : '拒绝' : '' }, { title: '最近调用', width: 150, render: (_, a: any) => d.last_by_app[a.id] ? <Time v={d.last_by_app[a.id]} /> : <span className="muted">没有流量</span> }]} /></Card></Grid.Col>
      <Grid.Col span={24} style={{ marginBottom: 16 }}><Card style={{ height: '100%' }}><Title>组件状态</Title><Table rowKey="component" pagination={false} data={d.components} noDataElement="还没有网关连上控制面。" columns={[{ title: '组件', dataIndex: 'component', render: v => COMPONENT[v] ?? v }, { title: '最近联系', dataIndex: 'ts', render: v => <Time v={v} /> }, { title: '策略版本', dataIndex: 'revision', render: v => v === d.revision ? v : <span className="caution">{v}，最新 {d.revision}</span> }]} /></Card></Grid.Col></Grid.Row>
  </>
}
