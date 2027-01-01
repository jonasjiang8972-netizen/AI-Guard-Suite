import { type FormEvent, type ReactNode, createContext, useContext, useEffect, useRef, useState } from 'react'

export const MODE: Record<string, string> = { observe: '观察', alert: '告警', block: '阻断' }
export const DECISION: Record<string, string> = { allow: '放行', deny: '拒绝', confirm: '需确认', redact: '脱敏', strip: '剥离' }
export const EFFECT: Record<string, string> = {
  passed: '已放行', blocked: '已拦截', modified: '已改写', pending: '等待确认', fail_open: '未检测，已放行', fail_closed: '未检测，已拒绝',
}
export const SEVERITY: Record<string, string> = { low: '低', medium: '中', high: '高' }
export const CHECKPOINTS: [string, string][] = [
  ['C0', '服务准入'], ['C1', '输入检测'], ['C2', '调用授权'], ['C3', '返回检测'], ['C4', '输出管控'],
]
export const PATHS: Record<string, string> = { delegated: '员工委托', nhi: 'Agent 自主', shadow: '影子 Agent' }
export const ACTION: Record<string, string> = { log: '只记录', redact: '脱敏后放行', strip: '剥离可疑片段', drop: '整段丢弃', deny: '拦截' }

export const time = (s?: string | null) => s ? new Date(s).toLocaleString('zh-CN', { hour12: false, month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '无'
export const Time = ({ v }: { v?: string | null }) => <time title={v ? `UTC ${v}` : ''} dateTime={v ?? ''}>{time(v)}</time>

/** 模式用三种形状区分：空心圆、半圆、实心方块，不只靠颜色。 */
export const Mode = ({ v }: { v?: string }) => v ? <span className={`mode mode-${v}`}><i aria-hidden />{MODE[v]}</span> : null
export const Effect = ({ v }: { v: string }) => <span className={`effect effect-${v}`}>{EFFECT[v] ?? v}</span>
export const Severity = ({ v }: { v: string }) => <span className={`sev sev-${v}`}>{SEVERITY[v] ?? v}</span>

export function Empty({ children }: { children: ReactNode }) { return <p className="empty">{children}</p> }
export function Failed({ error, retry }: { error: string; retry?: () => void }) {
  return error ? <p className="failed" role="alert">{error}{retry && <button className="link" onClick={retry}>重试</button>}</p> : null
}

export function Tabs({ items, value, onChange }: { items: [string, string, number?][]; value: string; onChange: (v: string) => void }) {
  return <div className="tabs" role="tablist">{items.map(([k, label, n]) =>
    <button key={k} role="tab" aria-selected={k === value} onClick={() => onChange(k)}>{label}{n ? <b>{n}</b> : null}</button>)}</div>
}

export function Table({ head, children, empty }: { head: string[]; children: ReactNode[]; empty: ReactNode }) {
  if (!children.length) return <Empty>{empty}</Empty>
  return <div className="scroll"><table><thead><tr>{head.map((h, i) => <th key={i}>{h}</th>)}</tr></thead><tbody>{children}</tbody></table></div>
}

/** 行可以用鼠标点，也可以用键盘打开。 */
export function Row({ onOpen, active, children }: { onOpen: () => void; active?: boolean; children: ReactNode }) {
  return <tr className={active ? 'open on' : 'open'} tabIndex={0} onClick={onOpen}
    onKeyDown={e => { if (e.key === 'Enter' && e.target === e.currentTarget) onOpen() }}>{children}</tr>
}

export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { ref.current?.showModal() }, [])
  return <dialog ref={ref} className={wide ? 'wide' : ''} onCancel={e => { e.preventDefault(); onClose() }} aria-label={title}>
    <header><h2>{title}</h2><button className="close" onClick={onClose} aria-label="关闭">×</button></header>{children}</dialog>
}

type Ask = { title: string; impact: ReactNode; action: string; danger?: boolean; needReason?: boolean; run: (reason: string) => Promise<unknown>; done: string }
const AskContext = createContext<(a: Ask) => void>(() => {})
const ToastContext = createContext<(s: string) => void>(() => {})
export const useAsk = () => useContext(AskContext)
export const useToast = () => useContext(ToastContext)

/** 操作确认框：写明影响范围，要求填原因（前端 PRD §6）。 */
export function Providers({ children }: { children: ReactNode }) {
  const [ask, setAsk] = useState<Ask | null>(null)
  const [toast, setToast] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => { if (toast) { const t = setTimeout(() => setToast(''), 4000); return () => clearTimeout(t) } }, [toast])
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (!ask) return
    setBusy(true); setError('')
    try {
      await ask.run(String(new FormData(e.currentTarget).get('reason') ?? '').trim())
      setToast(ask.done); setAsk(null)
    } catch (x) { setError((x as Error).message) } finally { setBusy(false) }
  }
  return <ToastContext.Provider value={setToast}><AskContext.Provider value={a => { setError(''); setAsk(a) }}>
    {children}
    {ask && <Dialog title={ask.title} onClose={() => setAsk(null)}><form onSubmit={submit}>
      <div className="impact">{ask.impact}</div>
      {ask.needReason !== false && <label>原因<textarea name="reason" required minLength={2} maxLength={500} rows={2} autoFocus /></label>}
      <Failed error={error} />
      <footer><button type="button" onClick={() => setAsk(null)}>取消</button><button className={ask.danger ? 'danger' : 'primary'} disabled={busy}>{ask.action}</button></footer>
    </form></Dialog>}
    <div className="toast" role="status">{toast && <span>{toast}</span>}</div>
  </AskContext.Provider></ToastContext.Provider>
}

/** 一次任务的完整链路：每个检查点是线路上的一站，命中的站点突出显示。 */
export function Trace({ rows }: { rows: any[] }) {
  return <ol className="trace">{rows.map(e => {
    const hit = e.decision !== 'allow' || e.hits?.length
    return <li key={e.id} className={`stop ${e.effect} ${hit ? 'hit' : ''}`}>
      <div className="sign">{e.event_type === 'confirmation' ? '确认' : e.checkpoint}</div>
      <div className="what">
        <p className="line"><strong>{e.event_type === 'confirmation' ? '发起人操作确认' : CHECKPOINTS.find(c => c[0] === e.checkpoint)?.[1] ?? e.checkpoint}</strong>
          <Effect v={e.effect} />{hit && e.effect === 'passed' && e.decision !== 'allow' && <span className="would">如果阻断会{DECISION[e.decision]}</span>}<Time v={e.ts} /></p>
        {(e.server || e.model) && <p className="mono">{e.tool ? `${e.server}/${e.tool}` : e.server || e.model}{e.destination && e.checkpoint === 'C4' ? `，去向：${DEST[e.destination] ?? e.destination}` : ''}</p>}
        {e.args_summary && <p>参数：<code>{e.args_summary}</code></p>}
        {e.hits?.length > 0 && <ul>{e.hits.map((h: any, i: number) => <li key={i}>{h.rule_name} <Mode v={h.mode} /> {h.labels?.join('、')}</li>)}</ul>}
        {e.excerpt && <blockquote>{e.excerpt}</blockquote>}
        {e.detail && <p className="muted">{e.detail}</p>}
      </div></li>
  })}</ol>
}
export const DEST: Record<string, string> = { employee: '内部员工', customer: '外部客户', external_mail: '外部邮箱', saas: '第三方 SaaS', model: '模型' }
