import { Alert, Button, Card, Form, Input, InputNumber, Link, List, Modal, Progress, Skeleton, Space, Table, Tag, Timeline, Typography } from '@arco-design/web-react'
import { useState } from 'react'
import { type User, api, may, useData } from '../api'
import { Facts, Failed, Panel, Reason, Search, type SearchField, Time, Title, match, openRow, pages, useToast } from '../ui'

const LEVEL: Record<string, [string, string]> = { high: ['高', 'red'], medium: ['中', 'orange'], low: ['低', 'green'] }
export const RiskTag = ({ v }: { v: string }) => v ? <Tag size="small" color={LEVEL[v][1]}>{LEVEL[v][0]}</Tag> : <Tag size="small">没有结论</Tag>
const FIELDS: SearchField[] = [['id|name', 'Agent'], ['owner', '负责人'], ['level', '风险', { high: '高', medium: '中', low: '低' }]]

/** 改权重：先看影响，再提交审批。 */
function Weights({ d, onClose, onDone }: { d: any; onClose: () => void; onDone: () => void }) {
  const [form] = Form.useForm(), [moves, setMoves] = useState<any[] | null>(null), [error, setError] = useState(''), [busy, setBusy] = useState(false), toast = useToast()
  const weights = Form.useWatch('weights', form) ?? d.rule.weights, sum = Object.keys(d.names).reduce((n, k) => n + (weights[k] ?? 0), 0)
  async function go(path: string) {
    let v: any
    try { v = path.endsWith('preview') ? form.getFieldsValue() : await form.validate() } catch { return }
    setBusy(true); setError('')
    try {
      const r = await api(path, 'POST', { weights: v.weights, high: v.high, medium: v.medium, ...(path.endsWith('rule') ? { reason: v.reason } : {}) })
      if (r.moves) setMoves(r.moves); else { toast('已提交审批，通过后重新打分'); onDone(); onClose() }
    } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return <Modal visible title="调整权重" onCancel={onClose} style={{ width: 640, maxWidth: '94vw' }} footer={<Space><Button onClick={() => { form.setFieldsValue(d.default); setMoves(null) }}>恢复默认</Button><Button loading={busy} disabled={sum !== 100} onClick={() => go('/api/risk/preview')}>看看影响</Button><Button type="primary" loading={busy} disabled={sum !== 100} onClick={() => go('/api/risk/rule')}>提交审批</Button></Space>}>
    <Form form={form} layout="vertical" className="two" initialValues={d.rule} onValuesChange={() => setMoves(null)}>{Object.entries(d.names).map(([k, l]) => <Form.Item key={k} label={l as string} field={`weights.${k}`}><InputNumber min={0} max={100} precision={0} suffix="分" /></Form.Item>)}
      <Form.Item label="多少分以上算高" field="high"><InputNumber min={1} max={100} precision={0} suffix="分" /></Form.Item><Form.Item label="多少分以上算中" field="medium"><InputNumber min={1} max={100} precision={0} suffix="分" /></Form.Item>
      <div className="wide">{sum !== 100 && <Alert type="warning" style={{ marginBottom: 16 }} content={`五项加起来是 ${sum}，要正好 100。`} />}{moves && <Alert type="info" style={{ marginBottom: 16 }} title={moves.length ? `${moves.length} 个 Agent 的分数会变` : '没有 Agent 的分数会变'} content={moves.map(m => <p key={m.id}>{m.id}：{m.from} → {m.to}{m.from_level !== m.to_level && `，从${LEVEL[m.from_level]?.[0] ?? '没有结论'}变成${LEVEL[m.to_level]?.[0] ?? '没有结论'}`}</p>)} />}<Reason label="为什么改" /></div></Form><Failed error={error} /></Modal>
}

export function Risk({ user }: { user: User }) {
  const { data: d, error, reload } = useData<any>('/api/risk', 20000), [q, setQ] = useState<any>({}), [open, setOpen] = useState(''), [edit, setEdit] = useState(false)
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const a = d.agents.find((x: any) => x.id === open), left = (x: any) => x.checks.filter((c: any) => !c.ok).length
  return <><Failed error={error} retry={reload} />
    {d.pending && <Alert type="info" style={{ marginBottom: 16 }} content={<>{d.pending.by} 提交了权重调整，等流程审批。<Link href="#/rules/changes">去查看</Link></>} />}
    <Card><Title extra={may(user, 'score') && <Button disabled={!!d.pending} onClick={() => setEdit(true)}>调整权重</Button>}>Agent 风险</Title>
      <p className="muted" style={{ marginBottom: 16 }}>按五项打分，满分 100，{d.rule.high} 分以上为高，{d.rule.medium} 分以上为中。分越高越该先处理。拿不到依据的项不按 0 分算，会标出来。</p>
      <Search fields={FIELDS} onSearch={setQ} />
      <Table rowKey="id" data={d.agents.filter((x: any) => match(x, q, FIELDS))} onRow={openRow(r => setOpen(r.id))} pagination={pages()} scroll={{ x: 900 }} noDataElement="没有符合条件的 Agent。" columns={[
        { title: 'Agent', render: (_, x: any) => <><strong>{x.id}</strong> {x.name}</> }, { title: '所属应用', dataIndex: 'app_name', render: v => v || <span className="caution">没有</span> }, { title: '负责人', dataIndex: 'owner', render: v => v || <span className="caution">没有</span> },
        { title: '风险分', width: 200, sorter: (x: any, y: any) => (x.total ?? 101) - (y.total ?? 101), render: (_, x: any) => <Space>{x.total == null ? '算不出' : <span className="num">{x.total}</span>}<RiskTag v={x.level} />{x.partial && <span className="caution">依据不全</span>}</Space> },
        { title: '上线前检查', width: 130, render: (_, x: any) => left(x) ? <span className="caution">{left(x)} 项没通过</span> : '全部通过' }, { title: '操作', width: 90, render: (_, x: any) => <Button type="text" size="small" onClick={() => setOpen(x.id)}>查看</Button> }]} /></Card>
    {d.log.length > 0 && <Card><Title>权重调整记录</Title><Table rowKey="ts" size="small" data={d.log} pagination={pages(5, true)} scroll={{ x: 640 }} columns={[{ title: '时间', width: 150, render: (_, x: any) => <Time v={x.ts} /> }, { title: '提交人', dataIndex: 'by', width: 100 }, { title: '审批人', dataIndex: 'approved_by', width: 100 }, { title: '五项权重', render: (_, x: any) => Object.keys(d.names).map(k => `${d.names[k]} ${x.weights[k]}`).join('、') }, { title: '原因', dataIndex: 'reason' }]} /></Card>}
    <Panel open={!!a} title={a && `${a.id} ${a.name}`} onClose={() => setOpen('')} width={760}>{a && <div className="stack">
      <Facts rows={[['风险分', <Space>{a.total ?? '算不出'}<RiskTag v={a.level} />{a.partial && <span className="caution">有依据没拿到，分数可能不准</span>}</Space>], ['负责人', a.owner || '没有'], ['所属应用', a.app_name || '没有']]} />
      <Typography.Title heading={6}>每一项的依据</Typography.Title>
      {a.items.map((x: any) => <div key={x.id}><Space>{<strong>{x.name}</strong>}<span className="num">{x.score == null ? '不计' : `${x.score} / ${x.weight}`}</span></Space>{x.share != null && <Progress percent={Math.round(x.share * 100)} showText={false} size="small" color={x.share >= 0.7 ? 'rgb(var(--red-6))' : x.share >= 0.4 ? 'rgb(var(--orange-6))' : undefined} />}{x.why.map((w: string) => <p key={w}>{w}</p>)}{x.missing.map((w: string) => <p key={w} className="caution">没拿到：{w}</p>)}</div>)}
      <Typography.Title heading={6}>上线前检查</Typography.Title>
      <List size="small" dataSource={a.checks} render={(c: any) => <List.Item key={c.text} extra={<span className="muted">{c.source}</span>}><Tag size="small" color={c.ok ? 'green' : 'orange'} style={{ marginRight: 8 }}>{c.ok ? '通过' : '没通过'}</Tag>{c.text}</List.Item>} />
      <p className="muted">{a.ready ? '全部通过，可以上线。' : '没通过的先处理，再上线。'}<Link href="#/rules/redteam">红队与复测</Link></p>
      {a.history.length > 0 && <><Typography.Title heading={6}>分数变化</Typography.Title><Timeline>{[...a.history].reverse().slice(0, 12).map((h: any) => <Timeline.Item key={h.day} label={h.day}>{h.total ?? '算不出'} <RiskTag v={h.level} /> <span className="muted">{h.why}</span></Timeline.Item>)}</Timeline></>}</div>}</Panel>
    {edit && <Weights d={d} onClose={() => setEdit(false)} onDone={reload} />}</>
}

/** 待认领清单（P-13）。 */
export function Claims({ user }: { user: User }) {
  const { data: d, error, reload } = useData<any>('/api/claims', 20000), [picked, setPicked] = useState<string[]>([]), [form] = Form.useForm(), [asking, setAsking] = useState<any[] | null>(null), [failed, setFailed] = useState(''), [busy, setBusy] = useState(false), toast = useToast(), edit = may(user, 'claims')
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const key = (x: any) => `${x.kind}:${x.id}`, rows = d.items.map((x: any) => ({ ...x, key: key(x) })), name = (id: string) => d.domains.find((x: any) => x.id === id)?.name ?? id
  const start = (items: any[], owner = '', domain = '') => { setFailed(''); form.resetFields(); form.setFieldsValue({ owner, domain_id: domain }); setAsking(items) }
  async function save() {
    let v: any
    try { v = await form.validate() } catch { return }
    setBusy(true); setFailed('')
    try { await api('/api/claims', 'POST', { items: asking!.map(x => ({ kind: x.kind, id: x.id })), owner: v.owner ?? '', domain_id: v.domain_id ?? '', reason: v.reason }); toast('已保存'); setAsking(null); setPicked([]); reload() } catch (e) { setFailed((e as Error).message) } finally { setBusy(false) }
  }
  return <><Failed error={error} retry={reload} />
    <Card><Title extra={edit && <Button type="primary" disabled={!picked.length} onClick={() => start(rows.filter((x: any) => picked.includes(x.key)))}>{picked.length ? `处理选中的 ${picked.length} 项` : '批量处理'}</Button>}>待认领</Title>
      <p className="muted" style={{ marginBottom: 16 }}>每个资产都要有在职的负责人，并且属于某个资源域。没有归属的列在这里，每周提醒一次系统管理员。{d.reminded && <>上次提醒：<Time v={d.reminded} />。</>}还没登记的在<Link href="#/assets/discovered">待登记</Link>。</p>
      <Table rowKey="key" data={rows} pagination={pages()} scroll={{ x: 900 }} noDataElement="全部资产都有归属。" rowSelection={edit ? { selectedRowKeys: picked, onChange: k => setPicked(k as string[]) } : undefined} columns={[
        { title: '资产', render: (_, x: any) => <>{x.name}<div className="muted">{x.kind_label} <span className="mono">{x.id}</span></div></> }, { title: '缺什么', render: (_, x: any) => x.why.map((w: string) => <p key={w} className="caution">{w}</p>) },
        { title: '建议', render: (_, x: any) => { const s = x.suggest, t = [x.no_owner && s.owner && `负责人 ${s.owner}`, x.no_domain && s.domain_id && `资源域 ${name(s.domain_id)}`].filter(Boolean).join('，'); return t ? <>{t}<div className="muted">依据：{s.why}</div></> : <span className="muted">没有线索</span> } }, { title: '最近改动', width: 150, render: (_, x: any) => <Time v={x.since} /> },
        ...(edit ? [{ title: '操作', width: 190, render: (_: any, x: any) => <><Button type="text" size="small" onClick={() => start([x], x.no_owner ? x.suggest.owner : '', x.no_domain ? x.suggest.domain_id : '')}>指定</Button>{x.no_owner && <Button type="text" size="small" onClick={() => start([x], 'me', x.no_domain ? x.suggest.domain_id : '')}>我来负责</Button>}</> }] : [])]} /></Card>
    {d.moved.length > 0 && <Card><Title>自动移交</Title><Table rowKey="id" data={d.moved} pagination={pages(5, true)} scroll={{ x: 560 }} columns={[{ title: '时间', width: 150, render: (_, x: any) => <Time v={x.ts} /> }, { title: '资产', dataIndex: 'target', width: 180, render: v => <span className="mono">{v}</span> }, { title: '说明', dataIndex: 'detail' }]} /></Card>}
    <Modal visible={!!asking} title={asking?.length === 1 ? `${asking[0].name} 归谁` : `给 ${asking?.length ?? 0} 项资产指定归属`} okText="保存" confirmLoading={busy} onOk={save} onCancel={() => setAsking(null)}><Form form={form} layout="vertical">
      <Form.Item label="负责人" field="owner" extra="员工编号、邮箱或部门名，不填就不改。填 me 表示我自己。"><Input /></Form.Item><Form.Item label="资源域" field="domain_id" extra="不填就不改。凭据和资源域本身不用填。"><Domains list={d.domains} /></Form.Item><Reason /></Form><Failed error={failed} /></Modal></>
}
const Domains = ({ list, value, onChange }: { list: any[]; value?: string; onChange?: (v: string) => void }) => <Space wrap>{[{ id: '', name: '不改' }, ...list].map(x => <Button key={x.id} size="small" type={(value ?? '') === x.id ? 'primary' : 'secondary'} onClick={() => onChange?.(x.id)}>{x.name}</Button>)}</Space>
