import { Button, Card, Empty, Form, Input, InputNumber, Link, Radio, Select, Skeleton, Space, Table } from '@arco-design/web-react'
import { useEffect, useRef, useState } from 'react'
import { type User, api, download, may, useData } from '../api'
import { Failed, Time, Title, pages, useToast } from '../ui'
import { Dialog, need } from './Access'

const TONE: Record<string, string> = { good: 'rgb(var(--green-6))', wait: 'rgb(var(--orange-5))', bad: 'rgb(var(--red-6))' }
const pct = (x: number) => x === 0 || x === 1 ? `${x * 100}%` : `${Math.min(99.9, Math.max(0.1, x * 100)).toFixed(1)}%`

/** 一项指标：大小按占比画成一条，下面逐段写明名字和数量。 */
function Row({ r }: { r: any }) {
  const parts = r.parts.filter((p: any) => p.n > 0)
  return <div className="measure"><div className="name">{r.link ? <Link href={`#/${r.link}`}>{r.name}</Link> : r.name}</div><div><strong className="num">{r.value}</strong>{parts.length > 0 && <div className="split" role="img" aria-label={parts.map((p: any) => `${p.name} ${p.n}`).join('，')}>{parts.map((p: any) => <i key={p.name} title={`${p.name} ${p.n}，${pct(p.share)}`} style={{ flexGrow: p.n, background: TONE[p.tone] }} />)}</div>}
    <p>{r.parts.map((p: any) => <span key={p.name} className="part"><i style={{ background: TONE[p.tone] }} />{p.name} {p.n}{r.parts.length > 1 && p.n > 0 && `（${pct(p.share)}）`}</span>)}</p><p className="muted">来源：{r.source}</p></div></div>
}

const LINES: [string, string, string][] = [['blocked', '拦截', 'rgb(var(--red-6))'], ['modified', '改写', 'rgb(var(--arcoblue-6))'], ['unchecked', '没检测到', 'rgb(var(--orange-6))']]
function Days({ rows, days }: { rows: any[]; days: number }) {
  const box = useRef<HTMLDivElement>(null), [w, setW] = useState(800), [at, setAt] = useState(-1), [view, setView] = useState('chart')
  useEffect(() => { if (!box.current) return; const o = new ResizeObserver(e => setW(Math.max(e[0].contentRect.width, 260))); o.observe(box.current); return () => o.disconnect() }, [view])
  const list = Array.from({ length: days }, (_, i) => { const day = new Date(Date.now() - (days - 1 - i) * 864e5).toISOString().slice(0, 10); return rows.find(r => r.day === day) ?? { day, calls: 0, blocked: 0, modified: 0, unchecked: 0 } })
  const H = 200, L = 44, B = 24, T = 10, peak = Math.max(...list.flatMap(r => LINES.map(([k]) => r[k]))), step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 50000, 100000].find(s => s * 4 >= peak) ?? Math.ceil(peak / 4)
  const x = (i: number) => L + (w - L - 12) * (days === 1 ? .5 : i / (days - 1)), y = (v: number) => T + (H - T - B) * (1 - v / (step * 4)), every = Math.ceil(days / Math.max(2, Math.floor(w / 90)))
  return <><div className="toolbar"><span className="muted">按天，日期是 UTC</span><Radio.Group type="button" size="small" value={view} onChange={setView} options={[{ value: 'chart', label: '图' }, { value: 'table', label: '表' }]} /></div>
    {view === 'table' ? <Table size="small" rowKey="day" data={[...list].reverse()} pagination={pages(10, true)} columns={[{ title: '日期', dataIndex: 'day' }, { title: '检查', dataIndex: 'calls' }, ...LINES.map(([k, l]) => ({ title: l, dataIndex: k }))]} /> : !peak ? <Empty description="这段时间没有拦截、改写或没检测到的请求" />
      : <div className="chart" ref={box} onMouseLeave={() => setAt(-1)} onMouseMove={e => { const r = box.current!.getBoundingClientRect(); setAt(Math.max(0, Math.min(days - 1, Math.round((e.clientX - r.left - L) / (w - L - 12) * (days - 1))))) }}><svg height={H} viewBox={`0 0 ${w} ${H}`} role="img" aria-label={`近 ${days} 天：${LINES.map(([k, l]) => `${l} ${list.reduce((n, r) => n + r[k], 0)} 次`).join('，')}`}>
        {[0, 1, 2, 3, 4].map(i => <g key={i}><line x1={L} x2={w} y1={y(i * step)} y2={y(i * step)} stroke="var(--color-border-2)" /><text x={L - 8} y={y(i * step) + 4} textAnchor="end">{(i * step).toLocaleString()}</text></g>)}
        {list.map((r, i) => (days - 1 - i) % every === 0 && <text key={r.day} x={x(i)} y={H - 6} textAnchor={i === days - 1 ? 'end' : 'middle'}>{r.day.slice(5)}</text>)}{at >= 0 && <line x1={x(at)} x2={x(at)} y1={T} y2={H - B} stroke="var(--color-border-4)" />}
        {LINES.map(([k, , c]) => <g key={k}><polyline fill="none" stroke={c} strokeWidth="2" strokeLinejoin="round" points={list.map((r, i) => `${x(i)},${y(r[k])}`).join(' ')} />{at >= 0 && <circle cx={x(at)} cy={y(list[at][k])} r="4" fill={c} stroke="var(--color-bg-2)" strokeWidth="2" />}</g>)}</svg>
        {at >= 0 && <div className="tip" style={at > days / 2 ? { right: w - x(at) + 10 } : { left: x(at) + 10 }}><b>{list[at].day}</b><div>检查 <b>{list[at].calls}</b></div>{LINES.map(([k, l, c]) => <div key={k} className="legend"><span><i style={{ background: c }} />{l} <b>{list[at][k]}</b></span></div>)}</div>}
        <div className="legend" style={{ marginTop: 8, justifyContent: 'center' }}>{LINES.map(([k, l, c]) => <span key={k}><i style={{ background: c }} />{l}</span>)}</div></div>}</>
}

/** 效能管理（P-15）。 */
export function Effectiveness() {
  const [days, setDays] = useState(30), [domain, setDomain] = useState(''), { data: d, error, reload } = useData<any>(`/api/effect?days=${days}&domain=${encodeURIComponent(domain)}`, 60000), gaps = useData<any>('/api/effect/gaps', 60000)
  const [keep, setKeep] = useState<any>(null), now = d ?? keep
  useEffect(() => { if (d) setKeep(d) }, [d])
  if (!now) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 8 }} />}</Card>
  return <><Card><Title extra={<Space wrap>{now.domains.length > 0 && <Select aria-label="资源域" value={domain} onChange={setDomain} style={{ width: 170 }} options={[{ value: '', label: '全部资源域' }, ...now.domains.map((x: any) => ({ value: x.id, label: x.name }))]} />}<Radio.Group type="button" value={days} onChange={setDays} options={[7, 30, 90].map(value => ({ value, label: `近 ${value} 天` }))} /></Space>}>效能管理</Title><Failed error={error} retry={reload} /><p className="muted">只有数量和占比，不含请求内容。全部数字都由系统算出，不能手工改。</p></Card>
    <div className="cards">{now.groups.map((g: any) => <Card key={g.id}><Title>{g.name}</Title>{g.rows.map((r: any) => <Row key={r.name} r={r} />)}</Card>)}</div>
    <Card><Title>趋势</Title><Days rows={now.trend} days={days} /></Card>
    <Card><Title>还没做完的</Title><Failed error={gaps.error} /><Table rowKey={(r: any) => r.kind + r.name} data={gaps.data?.items ?? []} loading={!gaps.data && !gaps.error} pagination={pages(10, true)} scroll={{ x: 560 }} noDataElement="没有缺口。" columns={[{ title: '类别', dataIndex: 'kind', width: 120 }, { title: '对象', dataIndex: 'name' }, { title: '原因', dataIndex: 'why' }]} /></Card>
    <Card><Title>让自己的 AI 来查</Title><p>产品自带一个只读的 MCP 服务，可以用对话查上面这些数字。按提问人的权限过滤，每次查询都记进管理员操作。</p><p className="mono" style={{ margin: '8px 0' }}>{now.mcp}</p><p className="muted">建议<Link href="#/assets/servers">登记成一个 MCP 服务</Link>，接入方式选“令牌交换”，再给可以查的 Agent 授权 <span className="mono">metrics.*</span> 工具。</p></Card></>
}

/** 服务商数据分析（FR-52）。 */
export function Analysis({ user }: { user: User }) {
  const { data: d, error, reload } = useData<any>('/api/analysis', 15000), [open, setOpen] = useState(false), toast = useToast(), mine = user.vendor
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const label = (r: any, k: string) => d.sources[r.doc.source].dims[k]
  return <><Failed error={error} retry={reload} /><Card><Title extra={mine && may(user, 'analysis', 'view') && <Button type="primary" onClick={() => setOpen(true)}>新的分析</Button>}>服务商数据分析</Title><p className="muted" style={{ marginBottom: 16 }}>在本地算，只能带走汇总数字。不到 {d.least} 次的格子不显示，其余四舍五入到 5；应用和 Agent 换成代号，没有任何原文。{!mine && '服务商每次算了什么、带走几次，都列在这里。'}</p>
    <Table rowKey="id" data={d.items} pagination={pages()} scroll={{ x: 860 }} noDataElement="还没有做过分析。" expandedRowRender={(r: any) => <Table rowKey={(x: any) => x.join()} size="small" pagination={pages(10, true)} data={r.doc.rows} columns={[...r.doc.dims.map((k: string, i: number) => ({ title: label(r, k), render: (_: any, x: any) => x[i] })), { title: '次数', render: (_: any, x: any) => x[r.doc.dims.length] }]} noDataElement="全部格子都太小，没有可以显示的。" />} columns={[
      { title: '时间', width: 150, render: (_, r: any) => <Time v={r.ts} /> }, { title: '谁', dataIndex: 'user_name', width: 90 }, { title: '用途', dataIndex: 'purpose' }, { title: '算了什么', render: (_, r: any) => `${d.sources[r.doc.source].name}，按${r.doc.dims.map((k: string) => label(r, k)).join('、')}，近 ${r.doc.days} 天` }, { title: '结果', width: 170, render: (_, r: any) => <>{r.doc.rows.length} 格{r.doc.hidden > 0 && <div className="muted">另有 {r.doc.hidden} 格太小，不显示</div>}</> },
      { title: '带走', width: 120, render: (_, r: any) => mine ? <Button type="text" size="small" onClick={() => download(`/api/analysis/${r.id}/take`, `analysis-${r.id}.csv`).then(reload).catch(e => toast(e.message, false))}>下载</Button> : r.taken ? `${r.taken} 次` : '没有' }]} /></Card>
    {open && <Dialog title="新的分析" ok="开始" done="算好了" onClose={() => setOpen(false)} init={{ source: 'hits', days: 30 }} save={async v => { await api('/api/analysis', 'POST', v); reload() }}>{(v: any) => <><Form.Item label="算什么" field="source"><Select options={Object.entries(d.sources).map(([value, s]: any) => ({ value, label: s.name }))} /></Form.Item><Form.Item key={v.source} label="按什么分组（最多 3 项）" field="dims" rules={[{ required: true, type: 'array', minLength: 1, maxLength: 3, message: '选 1 到 3 项' }]}><Select mode="multiple" options={Object.entries(d.sources[v.source ?? 'hits'].dims).map(([value, l]) => ({ value, label: l as string }))} /></Form.Item><Form.Item label="最近多少天" field="days"><InputNumber min={1} max={90} /></Form.Item><Form.Item label="用途" field="purpose" extra="客户看得到" rules={[...need('请填写用途'), { minLength: 5, message: '至少 5 个字' }]}><Input.TextArea maxLength={300} autoSize={{ minRows: 2 }} /></Form.Item></>}</Dialog>}</>
}
