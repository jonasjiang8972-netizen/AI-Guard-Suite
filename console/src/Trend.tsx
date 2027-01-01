import { Empty, Radio, Table } from '@arco-design/web-react'
import { useEffect, useRef, useState } from 'react'
import { CHECKPOINTS } from './ui'

const KINDS: [string, string, string, (r: any) => boolean][] = [
  ['stop', '拦截', 'rgb(var(--red-6))', r => r.effect === 'blocked' || r.effect === 'fail_closed'],
  ['edit', '改写', 'rgb(var(--arcoblue-6))', r => r.effect === 'modified'],
  ['watch', '观察命中', 'var(--chart-observe)', r => r.effect === 'passed' && r.decision !== 'allow'],
]
const H = 220, TOP = 12, BOTTOM = 26, LEFT = 40

/** 近 7 天命中趋势：每天一根堆叠柱，可按检查点筛选，也可切成表格看数字。 */
export function Trend({ series }: { series: any[] }) {
  const box = useRef<HTMLDivElement>(null), [w, setW] = useState(800), [cp, setCp] = useState(''), [view, setView] = useState('chart'), [at, setAt] = useState(-1)
  useEffect(() => { if (!box.current) return; const o = new ResizeObserver(e => setW(Math.max(e[0].contentRect.width, 260))); o.observe(box.current); return () => o.disconnect() }, [view])
  const days = Array.from({ length: 7 }, (_, i) => new Date(Date.now() - (6 - i) * 864e5).toISOString().slice(0, 10))
  const rows = days.map(day => { const r: any = { day, key: day, total: 0 }; for (const [k, , , f] of KINDS) { r[k] = series.filter(x => x.d === day && (!cp || x.checkpoint === cp) && f(x)).reduce((n, x) => n + x.n, 0); r.total += r[k] } return r })
  const peak = Math.max(...rows.map(r => r.total)), step = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 50000].find(s => s * 4 >= peak) ?? Math.ceil(peak / 4), max = step * 4
  const band = (w - LEFT) / 7, bar = Math.min(24, band * .5), y = (v: number) => TOP + (H - TOP - BOTTOM) * (1 - v / max)
  return <><div className="toolbar"><Radio.Group type="button" size="small" value={cp} onChange={setCp} options={[{ value: '', label: '全部检查点' }, ...CHECKPOINTS.map(([value, l]) => ({ value, label: `${value} ${l}` }))]} />
    <Radio.Group type="button" size="small" value={view} onChange={setView} options={[{ value: 'chart', label: '图' }, { value: 'table', label: '表' }]} /></div>
    {view === 'table' ? <Table size="small" pagination={false} data={rows} columns={[{ title: '日期（UTC）', dataIndex: 'day' }, ...KINDS.map(([k, l]) => ({ title: l, dataIndex: k })), { title: '合计', dataIndex: 'total' }]} />
      : peak === 0 ? <Empty description="近 7 天没有命中" /> : <div className="chart" ref={box} onMouseLeave={() => setAt(-1)}>
        <svg height={H} viewBox={`0 0 ${w} ${H}`} role="img" aria-label={`近 7 天命中：${rows.map(r => `${r.day} ${r.total} 次`).join('，')}`}>
          {[0, 1, 2, 3, 4].map(i => <g key={i}><line x1={LEFT} x2={w} y1={y(i * step)} y2={y(i * step)} stroke="var(--color-border-2)" /><text x={LEFT - 8} y={y(i * step) + 4} textAnchor="end">{(i * step).toLocaleString()}</text></g>)}
          {rows.map((r, i) => { const x = LEFT + band * i + (band - bar) / 2; let base = 0; const shown = KINDS.filter(([k]) => r[k] > 0)
            return <g key={r.day}>{at === i && <rect x={LEFT + band * i} y={TOP} width={band} height={H - TOP - BOTTOM} fill="var(--color-fill-2)" />}
              {shown.map(([k, , color], n) => { const y1 = y(base + r[k]), y0 = y(base) - (n ? 2 : 0), h = Math.max(y0 - y1, 1); base += r[k]; const round = n === shown.length - 1 ? Math.min(4, h) : 0
                return <path key={k} fill={color} d={`M${x},${y1 + h}V${y1 + round}q0,-${round} ${round},-${round}h${bar - 2 * round}q${round},0 ${round},${round}V${y1 + h}Z`} /> })}
              <text x={LEFT + band * (i + .5)} y={H - 6} textAnchor="middle">{r.day.slice(5)}</text>
              <rect x={LEFT + band * i} y={0} width={band} height={H} fill="transparent" onMouseEnter={() => setAt(i)} /></g> })}
        </svg>
        {at >= 0 && <div className="tip" style={at > 3 ? { right: w - LEFT - band * at + 4 } : { left: LEFT + band * (at + 1) + 4 }}><b>{rows[at].day}</b>{KINDS.map(([k, l, color]) => <div key={k} className="legend"><span><i style={{ background: color }} />{l} <b>{rows[at][k]}</b></span></div>)}</div>}
        <div className="legend" style={{ marginTop: 8, justifyContent: 'center' }}>{KINDS.map(([k, l, color]) => <span key={k}><i style={{ background: color }} />{l}</span>)}</div></div>}
  </>
}
