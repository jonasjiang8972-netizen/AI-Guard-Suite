import { Alert, Badge, Button, DatePicker, Descriptions, Drawer, Form, Grid, Input, Message, Modal, Select, Tag, Timeline, Typography } from '@arco-design/web-react'
import { IconEye, IconNotification, IconRefresh, IconSearch, IconStop } from '@arco-design/web-react/icon'
import { type ReactNode, createContext, useContext, useState } from 'react'

export const MODE: Record<string, string> = { observe: '观察', alert: '告警', block: '阻断' }
export const DECISION: Record<string, string> = { allow: '放行', deny: '拒绝', confirm: '需确认', redact: '脱敏', strip: '剥离' }
export const EFFECT: Record<string, string> = { passed: '已放行', blocked: '已拦截', modified: '已改写', pending: '等待确认', fail_open: '未检测，已放行', fail_closed: '未检测，已拒绝' }
export const SEVERITY: Record<string, string> = { low: '低', medium: '中', high: '高' }
export const CHECKPOINTS: [string, string][] = [['C0', '服务准入'], ['C1', '输入检测'], ['C2', '调用授权'], ['C3', '返回检测'], ['C4', '输出管控']]
export const PATHS: Record<string, string> = { delegated: '员工委托', nhi: 'Agent 自主', shadow: '影子 Agent' }
export const ACTION: Record<string, string> = { log: '只记录', redact: '脱敏后放行', strip: '剥离可疑片段', drop: '整段丢弃', deny: '拦截' }
export const DEST: Record<string, string> = { employee: '内部员工', customer: '外部客户', external_mail: '外部邮箱', saas: '第三方 SaaS', model: '模型' }
export const TIER: Record<string, string> = { observe: '只观察', annotated: '共享账号加标注', exchange: '令牌交换' }
export const options = (o: Record<string, string>) => Object.entries(o).map(([value, label]) => ({ value, label }))

export const time = (s?: string | null) => s ? new Date(s).toLocaleString('zh-CN', { hour12: false, month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '无'
export const Time = ({ v }: { v?: string | null }) => <time className="num" style={{ whiteSpace: 'nowrap' }} title={v ? `UTC ${v}` : ''} dateTime={v ?? ''}>{time(v)}</time>

// 状态都有图标或文字，不只靠颜色（前端 PRD §6）
const MODE_TAG: Record<string, [string, ReactNode]> = { observe: ['arcoblue', <IconEye />], alert: ['orange', <IconNotification />], block: ['red', <IconStop />] }
export const Mode = ({ v }: { v?: string }) => v ? <Tag size="small" color={MODE_TAG[v][0]} icon={MODE_TAG[v][1]}>{MODE[v]}</Tag> : null
const EFFECT_BADGE: Record<string, any> = { passed: 'success', blocked: 'error', modified: 'processing', pending: 'warning', fail_open: 'warning', fail_closed: 'error' }
export const Effect = ({ v }: { v: string }) => <Badge status={EFFECT_BADGE[v] ?? 'default'} text={EFFECT[v] ?? v} />
export const Severity = ({ v }: { v: string }) => <Tag size="small" color={({ high: 'red', medium: 'orange', low: 'gray' } as any)[v]}>{SEVERITY[v] ?? v}</Tag>

export function Failed({ error, retry }: { error?: string | false; retry?: () => void }) {
  return error ? <Alert type="error" content={error} action={retry && <Button size="mini" type="text" onClick={retry}>重试</Button>} style={{ marginBottom: 16 }} /> : null
}
export const Title = ({ children, extra }: { children: ReactNode; extra?: ReactNode }) => <div className="head"><Typography.Title heading={6}>{children}</Typography.Title>{extra}</div>
export const Facts = ({ rows, cols = 1 }: { rows: [ReactNode, ReactNode][]; cols?: number }) => <Descriptions column={cols === 1 ? 1 : { xs: 1, lg: 2, xl: cols }} size="small" border labelStyle={{ width: cols === 1 ? 130 : 90 }} data={rows.map(([label, value], key) => ({ key, label, value }))} />

/** 点行打开详情，键盘也能操作。行里的按钮、链接和勾选框不触发。 */
export const openRow = (open: (r: any) => void) => (r: any) => ({
  className: 'clickable', tabIndex: 0,
  onClick: (e: any) => { if (!e.target.closest('button, a, input, label, .arco-table-operation')) open(r) },
  onKeyDown: (e: any) => { if (e.key === 'Enter' && e.target === e.currentTarget) open(r) },
})
export const pages = (pageSize = 10, hideOnSinglePage = false) => ({ defaultPageSize: pageSize, showTotal: true, sizeCanChange: true, hideOnSinglePage })

/** 右侧抽屉：列表页的详情都用它。 */
export function Panel({ title, open, onClose, width = 680, footer = null, children }: { title: ReactNode; open: boolean; onClose: () => void; width?: number; footer?: ReactNode; children: ReactNode }) {
  return <Drawer title={title} visible={open} onCancel={onClose} width={Math.min(innerWidth, width)} footer={footer} unmountOnExit>{/* 打开时焦点落在内容开头，不然会跳到第一个链接，长内容就滚到底了 */}<div tabIndex={-1} data-autofocus style={{ outline: 'none' }}>{children}</div></Drawer>
}

/** 列表页顶部的查询表单（Arco Design Pro 查询表格）。key 里用 | 连接多个字段，任意一个符合即可。 */
export type SearchField = [key: string, label: string, kind?: Record<string, string> | 'range']
export function Search({ fields, onSearch }: { fields: SearchField[]; onSearch: (v: any) => void }) {
  const [form] = Form.useForm()
  return <Form form={form} className="search" labelAlign="left" labelCol={{ span: 6 }} wrapperCol={{ span: 18 }} onSubmit={onSearch}>
    <Grid.Row gutter={24} className="fields">{fields.map(([k, l, t]) => <Grid.Col key={k} xs={24} md={12} xxl={8}><Form.Item field={k} label={l}>
      {t === 'range' ? <DatePicker.RangePicker showTime allowClear style={{ width: '100%' }} /> : t ? <Select allowClear placeholder="全部" options={options(t)} /> : <Input allowClear placeholder={`请输入${/^\w/.test(l) ? ' ' : ''}${l}`} />}</Form.Item></Grid.Col>)}</Grid.Row>
    <div className="buttons"><Button type="primary" htmlType="submit" icon={<IconSearch />}>查询</Button><Button icon={<IconRefresh />} onClick={() => { form.resetFields(); onSearch({}) }}>重置</Button></div></Form>
}
export const match = (row: any, q: any, fields: SearchField[]) => fields.every(([k, , t]) => {
  const v = q[k]
  return v == null || v === '' || k.split('|').some(f => t ? String(row[f]) === v : String(row[f] ?? '').toLowerCase().includes(String(v).trim().toLowerCase()))
})

/** 必填的原因输入，各种变更都用同一条规则。 */
export const Reason = ({ label = '原因' }: { label?: string }) => <Form.Item label={label} field="reason" normalize={v => v?.trimStart()} rules={[{ required: true, message: '请填写原因' }, { minLength: 2, message: '至少 2 个字' }]}><Input.TextArea maxLength={500} autoSize={{ minRows: 2 }} /></Form.Item>

type Ask = { title: string; impact: ReactNode; action: string; danger?: boolean; needReason?: boolean; run: (reason: string) => Promise<unknown>; done: string }
const AskContext = createContext<(a: Ask) => void>(() => {})
export const useAsk = () => useContext(AskContext)
export const useToast = () => (s: string, ok = true) => { ok ? Message.success(s) : Message.warning(s) }

/** 操作确认框：写明影响范围，要求填原因（前端 PRD §6）。 */
export function Providers({ children }: { children: ReactNode }) {
  const [ask, setAsk] = useState<Ask | null>(null), [open, setOpen] = useState(false), [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const [form] = Form.useForm()
  async function submit() {
    if (!ask) return
    let reason = ''
    if (ask.needReason !== false) { try { reason = (await form.validate()).reason.trim() } catch { return } }
    setBusy(true); setError('')
    try { await ask.run(reason); Message.success(ask.done); setOpen(false) } catch (x) { setError((x as Error).message) } finally { setBusy(false) }
  }
  return <AskContext.Provider value={a => { setError(''); form.resetFields(); setAsk(a); setOpen(true) }}>{children}
    <Modal visible={open} title={ask?.title} okText={ask?.action} confirmLoading={busy} onOk={submit} onCancel={() => setOpen(false)} okButtonProps={{ status: ask?.danger ? 'danger' : 'default' }} unmountOnExit>
      <div style={{ marginBottom: 16 }}>{ask?.impact}</div>
      {ask?.needReason !== false && <Form form={form} layout="vertical"><Reason /></Form>}
      <Failed error={error} /></Modal>
  </AskContext.Provider>
}

/** 一次任务的完整链路，按检查点先后排列。 */
export function Trace({ rows, extra }: { rows: any[]; extra?: (e: any) => ReactNode }) {
  return <Timeline className="trace">{rows.map(e => {
    const hit = e.decision !== 'allow' || e.hits?.length > 0 || e.event_type === 'identity', stop = e.effect === 'blocked' || e.effect === 'fail_closed', human = e.event_type === 'confirmation', note = e.event_type === 'identity'
    return <Timeline.Item key={e.id} dotColor={stop ? 'rgb(var(--red-6))' : hit || e.effect === 'fail_open' ? 'rgb(var(--orange-6))' : 'rgb(var(--green-6))'}>
      <p><strong>{note ? '身份提醒' : human ? '发起人操作确认' : `${e.checkpoint} ${CHECKPOINTS.find(c => c[0] === e.checkpoint)?.[1] ?? ''}`}</strong>　<Effect v={e.effect} />　<span className="muted"><Time v={e.ts} /></span></p>
      {hit && e.effect === 'passed' && e.decision !== 'allow' && <p className="caution">如果阻断会{DECISION[e.decision]}</p>}
      {(e.server || e.model) && <p className="mono">{e.tool ? `${e.server}/${e.tool}` : e.server || e.model}{e.destination && e.checkpoint === 'C4' ? `，去向：${DEST[e.destination] ?? e.destination}` : ''}</p>}
      {e.args_summary && <p>参数：<code>{e.args_summary}</code></p>}
      {e.hits?.map((h: any, i: number) => <p key={i}>{h.rule_name} <Mode v={h.mode} /> {h.labels?.join('、')}</p>)}
      {e.excerpt && <blockquote>{e.excerpt}</blockquote>}{e.detail && <p className="muted">{e.detail}</p>}{extra?.(e)}
    </Timeline.Item>
  })}</Timeline>
}
