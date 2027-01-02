import { Alert, Button, Card, Checkbox, DatePicker, Empty, Form, Input, InputNumber, InputTag, Link, List, Modal, Select, Skeleton, Space, Spin, Table, Tabs, Timeline, Typography } from '@arco-design/web-react'
import { IconDelete, IconPlus } from '@arco-design/web-react/icon'
import { type ReactNode, useEffect, useState } from 'react'
import { Bench, OUT, percent } from './Bench'
import { type User, api, may, useData } from '../api'
import { ACTION, CHECKPOINTS, DEST, Facts, Failed, MODE, Mode, Panel, Reason, SEVERITY, Search, type SearchField, Time, Title, match, openRow, options, pages, useAsk, useToast } from '../ui'

const KIND: Record<string, string> = { content: '内容检测', tool_grant: '工具授权', field_filter: '返回字段', builtin: '内置' }
const OPS: Record<string, string> = {
  equals_claim: '等于当前用户的', in: '只能是', not_in: '不是', matches: '符合格式', max: '不超过', min: '不低于', domain_in: '收件域名属于', domain_not_in: '收件域名不属于',
  path_within: '路径在目录内', sql_readonly: '是只读查询', exists: '必填',
}
const LISTS = ['in', 'not_in', 'domain_in', 'domain_not_in', 'path_within']
const CATEGORIES: [string, string][] = [['injection', '注入'], ['jailbreak', '越狱'], ['privilege_claim', '自称管理员'], ['indirect_injection', '间接注入'], ['hidden_text', '隐藏文字'], ['malicious_link', '可疑链接'], ['external_link.image', '图片和自动加载的外链'], ['external_link', '全部外链'], ['pii', '个人信息'], ['secret', '密钥和凭据'], ['guard', '检测模型判定']]
const SCOPE: [string, string][] = [['apps', '应用'], ['agents', 'Agent'], ['servers', 'MCP 服务'], ['tools', '工具'], ['user_roles', '员工角色'], ['destinations', '输出去向']]
const cond = (c: any) => `${c.arg} ${OPS[c.op]}${c.op === 'equals_claim' ? ` ${c.value}` : Array.isArray(c.value) ? ` ${c.value.join('、')}` : c.value != null ? ` ${c.value}` : ''}`

function Body({ r }: { r: any }) {
  const scope = SCOPE.filter(([k]) => r.scope?.[k]?.length).map(([k, l]) => [l, r.scope[k].map((x: string) => DEST[x] ?? x).join('、')])
  const rows: [string, any][] = [
    ['类型', `${CHECKPOINTS.find(c => c[0] === r.checkpoint)?.join(' ')}，${KIND[r.kind]}`], ['模式', <Mode v={r.mode} />],
    ...r.overrides.map((o: any) => [`对 ${[...o.apps, ...o.tools, ...o.user_roles].join('、')}`, <Mode v={o.mode} />] as [string, any]),
    ...(scope.length ? scope : [['适用范围', '全部']]) as [string, any][],
    ...(r.categories?.length ? [['检测类别', r.categories.map((c: string) => CATEGORIES.find(x => x[0] === c)?.[1] ?? c).join('、')]] : []) as [string, any][],
    ...(r.keywords?.length ? [['关键词', r.keywords.join('、')]] : []) as [string, any][], ...(r.categories?.some((c: string) => c.startsWith('external_link')) ? [['放行的域名', r.allowed_domains?.join('、') || '没有，外链一律处理']] : []) as [string, any][], ...(r.limit ? [['门槛', `${r.limit}`]] : []) as [string, any][], ...(r.kind === 'content' ? [['处置', ACTION[r.action]]] : []) as [string, any][],
    ...(r.kind === 'tool_grant' ? [['放行条件', r.allow_if.map(cond).join('；') || '无附加条件'], ['需发起人确认', r.always_confirm ? '每次都要' : r.confirm_if.map(cond).join('；') || '不需要'], ['Agent 自主调用', r.allow_autonomous ? '允许' : '不允许']] : []) as [string, any][],
    ...(r.allowed_fields?.length ? [['允许返回的字段', r.allowed_fields.join('、')]] : []) as [string, any][], ...(r.mask_fields?.length ? [['打码的字段', r.mask_fields.join('、')]] : []) as [string, any][],
    ['等级', SEVERITY[r.severity]], ...(r.enabled ? [] : [['启用', '已停用']]) as [string, any][],
  ]
  return <Facts rows={rows} />
}

const Tags = (p: any) => <InputTag allowClear saveOnBlur tokenSeparators={[',', '，']} placeholder="输入后按回车" {...p} />
const NO_VALUE = ['sql_readonly', 'exists']
const initial = (op: string) => LISTS.includes(op) ? [] : undefined

/** 放行条件、确认条件的编辑框。作为表单控件使用，值由外层 Form 管理。 */
function Conditions({ value = [], onChange = () => {} }: { value?: any[]; onChange?: (v: any[]) => void }) {
  const set = (i: number, patch: any) => onChange(value.map((c, n) => n === i ? { ...c, ...patch } : c))
  return <>{value.map((c, i) => <div key={i} className="cond"><Input aria-label="参数名" placeholder="参数名，如 to" value={c.arg} onChange={arg => set(i, { arg })} />
    <Select aria-label="条件" value={c.op} onChange={op => set(i, { op, value: initial(op) })} options={options(OPS)} />
    {NO_VALUE.includes(c.op) ? <span /> : LISTS.includes(c.op) ? <Tags value={c.value ?? []} onChange={(v: any) => set(i, { value: v })} /> : ['max', 'min'].includes(c.op) ? <InputNumber aria-label="值" placeholder="数值" value={c.value} onChange={v => set(i, { value: v })} /> : <Input aria-label="值" placeholder={c.op === 'equals_claim' ? '令牌字段，如 customer_id' : '值'} value={c.value} onChange={v => set(i, { value: v })} />}
    <Button icon={<IconDelete />} aria-label="删除这个条件" onClick={() => onChange(value.filter((_, n) => n !== i))} /></div>)}
    <Button type="dashed" icon={<IconPlus />} onClick={() => onChange([...value, { arg: '', op: 'in', value: [] }])}>添加条件</Button></>
}
const complete = { validator: (v: any[] | undefined, cb: (e?: ReactNode) => void) => cb(v?.some(c => !c.arg?.trim() || !NO_VALUE.includes(c.op) && (c.value == null || c.value === '' || Array.isArray(c.value) && !c.value.length)) ? '每个条件都要填参数名和值' : undefined) }

function Overrides({ value = [], onChange = () => {} }: { value?: any[]; onChange?: (v: any[]) => void }) {
  const set = (i: number, patch: any) => onChange(value.map((c, n) => n === i ? { ...c, ...patch } : c))
  return <>{value.map((o, i) => <div key={i} className="cond over"><Tags placeholder="应用编号，按回车确认" value={o.apps} onChange={(apps: any) => set(i, { apps })} /><Select aria-label="模式" value={o.mode} onChange={mode => set(i, { mode })} options={options(MODE)} /><Button icon={<IconDelete />} aria-label="删除" onClick={() => onChange(value.filter((_, n) => n !== i))} /></div>)}
    <Button type="dashed" icon={<IconPlus />} onClick={() => onChange([...value, { apps: [], mode: 'block' }])}>添加应用</Button></>
}

function Editor({ rule, onClose, onSaved }: { rule: any; onClose: () => void; onSaved: () => void }) {
  const [form] = Form.useForm()
  const kind = Form.useWatch('kind', form) ?? rule.kind, cp = Form.useWatch('checkpoint', form) ?? rule.checkpoint
  const [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const toast = useToast()
  const links = (Form.useWatch('categories', form) ?? rule.categories ?? []).some((c: string) => c.startsWith('external_link'))
  const isNew = !rule.id, builtin = kind === 'builtin'
  const kinds: Record<string, [string, string][]> = { content: [['C1', '输入检测'], ['C3', '返回检测'], ['C4', '输出管控']], tool_grant: [['C2', '调用授权']], field_filter: [['C3', '返回检测']], builtin: [[rule.checkpoint, CHECKPOINTS.find(c => c[0] === rule.checkpoint)![1]]] }
  const actions = Object.fromEntries(Object.entries(ACTION).filter(([k]) => cp === 'C3' || !['strip', 'drop'].includes(k)))
  async function save() {
    let v: any
    try { v = await form.validate() } catch { return }
    const fix = (cs: any[] = []) => cs.map(c => ({ arg: c.arg.trim(), op: c.op, value: NO_VALUE.includes(c.op) ? null : c.value }))
    const body: any = { ...rule, id: v.id?.trim() ?? rule.id, name: v.name?.trim() ?? rule.name, kind, checkpoint: cp, mode: v.mode, severity: v.severity, enabled: v.enabled,
      overrides: (v.overrides ?? []).filter((o: any) => o.apps.length || o.tools?.length || o.user_roles?.length || o.agents?.length || o.servers?.length) }
    if (!builtin) body.scope = Object.fromEntries(SCOPE.map(([k]) => [k, v.scope?.[k] ?? []]))
    if (kind === 'content') Object.assign(body, { categories: v.categories ?? [], keywords: v.keywords ?? [], action: v.action, allowed_domains: v.allowed_domains ?? [], alert: !!v.alert })
    if (rule.limit) body.limit = v.limit || rule.limit
    if (kind === 'tool_grant') Object.assign(body, { allow_if: fix(v.allow_if), confirm_if: fix(v.confirm_if), always_confirm: !!v.always_confirm, allow_autonomous: !!v.allow_autonomous })
    if (kind === 'field_filter') Object.assign(body, { allowed_fields: v.allowed_fields ?? [], mask_fields: v.mask_fields ?? [] })
    for (const k of ['version', 'active', 'latest_version', 'source', 'pending_change', 'in_progress', 'false_positives', 'hits', 'enforced']) delete body[k]
    setBusy(true)
    try {
      const r = await api('/api/rules', 'POST', { rule: body, reason: v.reason })
      toast(r.conflicts.length ? `草稿已保存。提醒：${r.conflicts[0]}` : '草稿已保存，接着做沙箱测试'); onSaved(); onClose(); location.hash = `#/rules/bench/${r.rule_id}@${r.version}`
    } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  const need = (message: string) => [{ required: true, message }]
  return <Panel open width={820} title={isNew ? '新建规则' : `修改 ${rule.name}`} onClose={onClose} footer={<Space><Button onClick={onClose}>取消</Button><Button type="primary" loading={busy} onClick={save}>保存并测试</Button></Space>}>
    <Form form={form} layout="vertical" initialValues={rule} className="two" onValuesChange={c => { if (c.kind) form.setFieldValue('checkpoint', kinds[c.kind as string][0][0]); if ((c.kind || c.checkpoint) && form.getFieldValue('checkpoint') !== 'C3' && ['strip', 'drop'].includes(form.getFieldValue('action') as string)) form.setFieldValue('action', 'log') }}>
      {isNew && <><Form.Item label="类型" field="kind"><Select options={['tool_grant', 'content', 'field_filter'].map(value => ({ value, label: KIND[value] }))} /></Form.Item>
        <Form.Item label="编号" field="id" rules={[...need('请填写编号'), { match: /^[a-z0-9][a-z0-9._-]+$/, message: '用小写字母、数字、点、横线和下划线' }]}><Input placeholder="如 c2.erp-read" /></Form.Item></>}
      {!builtin && <><Form.Item label="名称" field="name" rules={need('请填写名称')}><Input /></Form.Item><Form.Item label="检查点" field="checkpoint"><Select options={kinds[kind].map(([value, l]) => ({ value, label: `${value} ${l}` }))} /></Form.Item></>}
      <Form.Item label="模式" field="mode"><Select options={options(MODE)} /></Form.Item><Form.Item label="等级" field="severity"><Select options={options(SEVERITY)} /></Form.Item>
      {kind === 'content' && <><Form.Item className="wide" label="检测类别" field="categories"><Checkbox.Group options={CATEGORIES.map(([value, label]) => ({ value, label }))} /></Form.Item><Form.Item label="关键词" field="keywords"><Tags placeholder="如 内部底价，按回车确认" /></Form.Item><Form.Item label="命中后" field="action"><Select options={options(actions)} /></Form.Item>{links && <Form.Item className="wide" label="放行的域名" field="allowed_domains" extra="子域名一起放行。不要写能转发任意网址的服务，例如图片代理、短链接、别人也能上传的图床。"><Tags placeholder="如 corp.example，按回车确认" /></Form.Item>}<Form.Item className="wide" field="alert" triggerPropName="checked"><Checkbox>命中时另外告警（脱敏后照常放行的，平时不告警）</Checkbox></Form.Item></>}
      {builtin && rule.limit > 0 && <Form.Item label={({ 'c2.call-limit': '一次任务最多调用几次', 'c2.loop': '同样的调用做几次算反复', 'c2.read-then-send': '读过几个系统之后外发算异常' } as any)[rule.id] ?? '门槛'} field="limit" rules={need('请填写')}><InputNumber min={1} max={100000} precision={0} /></Form.Item>}
      {kind === 'tool_grant' && <><Form.Item className="wide" label="放行条件" extra="全部满足才放行，不满足即拒绝。" field="allow_if" rules={[complete]}><Conditions /></Form.Item><Form.Item className="wide" label="需要发起人确认的情况" extra="满足任意一条，就要发起人本人确认。" field="confirm_if" rules={[complete]}><Conditions /></Form.Item>
        <Form.Item field="always_confirm" triggerPropName="checked"><Checkbox>每次都要发起人确认</Checkbox></Form.Item><Form.Item field="allow_autonomous" triggerPropName="checked"><Checkbox>允许 Agent 自主调用（没有员工发起）</Checkbox></Form.Item></>}
      {kind === 'field_filter' && <><Form.Item label="允许返回的字段" field="allowed_fields"><Tags placeholder="如 id、contact.name" /></Form.Item><Form.Item label="打码的字段" field="mask_fields"><Tags placeholder="如 contact.phone" /></Form.Item></>}
      {!builtin && <><Typography.Title heading={6} className="wide">适用范围（不填表示不限）</Typography.Title>{SCOPE.filter(([k]) => kind === 'content' || k !== 'destinations').map(([k, l]) => <Form.Item key={k} label={k === 'user_roles' && kind === 'tool_grant' ? `${l}（* 为全部；不填则员工不能用）` : l} field={`scope.${k}`}>{k === 'destinations' ? <Select mode="multiple" allowClear options={options(DEST)} /> : <Tags placeholder={k === 'tools' ? '服务编号/工具名，按回车确认' : undefined} />}</Form.Item>)}</>}
      <Form.Item className="wide" label="按应用单独设置模式" field="overrides"><Overrides /></Form.Item>
      <Form.Item className="wide" field="enabled" triggerPropName="checked"><Checkbox>启用</Checkbox></Form.Item>
      <div className="wide"><Reason label="修改原因" /></div></Form><Failed error={error} /></Panel>
}

/** 回退前检查：先列出连带影响和样本重跑结果，再由用户确认（FR-50）。 */
function Rollback({ id, version, onClose, onDone }: { id: string; version: number; onClose: () => void; onDone: () => void }) {
  const [check, setCheck] = useState<any>(null), [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const [form] = Form.useForm()
  const toast = useToast()
  const [tries, setTries] = useState(0)
  useEffect(() => { setError(''); api(`/api/rules/${id}/rollback-check`, 'POST', { version }).then(setCheck, e => setError(e.message)) }, [id, version, tries])
  async function go() { let v: any; try { v = await form.validate() } catch { return } setBusy(true); try { await api(`/api/rules/${id}/rollback`, 'POST', { version, reason: v.reason }); toast(`已回退到版本 ${version}`); onDone(); onClose() } catch (e) { setError((e as Error).message) } finally { setBusy(false) } }
  return <Modal visible title={`回退到版本 ${version}`} okText="回退" okButtonProps={{ status: 'danger', disabled: !check }} confirmLoading={busy} onOk={go} onCancel={onClose}><div className="stack">
    {!check && !error && <Spin tip="正在检查连带影响，并用这条规则的样本重跑两个版本" style={{ display: 'block' }} />}
    {check && <><Alert type={check.impact.length ? 'warning' : 'success'} title="连带影响" content={check.impact.length ? check.impact.map((x: string) => <p key={x}>{x}</p>) : '没有发现牵连其他规则或工具。'} />
      <Alert type={check.regressions.length ? 'error' : 'success'} title="样本重跑" content={check.regressions.length ? <>有 {check.regressions.length} 条样本回退后结果会变差：{check.regressions.map((r: any) => <p key={r.id}>{r.name}（应{OUT[r.expect]}，回退后{OUT[r.got]}）</p>)}</> : `用现在这个版本的样本逐条对比，没有变差，用时 ${check.elapsed_ms} 毫秒。`} /></>}
    <p className="muted">只影响之后的请求，已拦截或已放行的请求撤不回来。不需要审批，操作会留痕。</p><Form form={form} layout="vertical"><Reason /></Form><Failed error={error} retry={check ? undefined : () => setTries(tries + 1)} /></div></Modal>
}

function Revoke({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const pad = (n: number) => String(n).padStart(2, '0'), local = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:00`
  const today = new Date(); today.setHours(0, 0, 0, 0)
  const [range, setRange] = useState<string[]>([local(today), local(new Date(Date.now() + 60000))])
  const [plan, setPlan] = useState<any[] | null>(null), [pick, setPick] = useState<string[]>([]), [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const [form] = Form.useForm()
  const toast = useToast()
  async function preview() {
    try { const [start, end] = range.map(x => new Date(x.replace(' ', 'T')).toISOString()), p = await api<any[]>('/api/rules/revoke-preview', 'POST', { start, end }); setPlan(p); setPick(p.filter(x => !x.skip).map(x => x.rule_id)); setError('') } catch (e) { setError((e as Error).message) }
  }
  async function go() { let v: any; try { v = await form.validate() } catch { return } setBusy(true); try { const r = await api('/api/rules/revoke', 'POST', { reason: v.reason, items: plan!.filter(p => pick.includes(p.rule_id)).map(p => ({ rule_id: p.rule_id, version: p.to })) }); toast(`已撤回 ${r.changed} 条规则的改动`); onDone(); onClose() } catch (e) { setError((e as Error).message) } finally { setBusy(false) } }
  return <Modal visible title="按时间撤回改动" style={{ width: 760, maxWidth: '94vw' }} okText={`撤回 ${pick.length} 条`} okButtonProps={{ status: 'danger', disabled: !plan || !pick.length }} confirmLoading={busy} onOk={go} onCancel={onClose}><div className="stack">
    <Space wrap><DatePicker.RangePicker showTime allowClear={false} value={range} onChange={v => { setRange(v); setPlan(null); setPick([]) }} /><Button onClick={preview}>列出这段时间改过的规则</Button></Space>
    {plan && <><Table rowKey="rule_id" size="small" data={plan} pagination={false} noDataElement="这段时间没有规则生效或变更。" rowSelection={{ selectedRowKeys: pick, onChange: k => setPick(k as string[]), checkboxProps: (p: any) => ({ disabled: !!p.skip }) }}
      columns={[{ title: '规则', dataIndex: 'name' }, { title: '改过', dataIndex: 'changes', width: 80, render: v => `${v} 次` }, { title: '撤回后', render: (_, p: any) => p.skip ? <span className="muted">{p.skip}</span> : <>{p.to ? `回到版本 ${p.to}` : '撤下这条新规则'}{p.impact.map((x: string) => <p key={x} className="caution">{x}</p>)}</> }]} />{plan.length > 0 && <Form form={form} layout="vertical"><Reason /></Form>}</>}<Failed error={error} /></div></Modal>
}

const KINDS: Record<string, string> = { preset: '出厂预置', approve: '审批生效', observe: '退回观察', rollback: '回退' }

function Detail({ r, user, reload }: { r: any; user: User; reload: () => void }) {
  const vs = useData<any[]>(`/api/rules/${r.id}/versions`), line = useData<any[]>(`/api/rules/${r.id}/timeline`)
  const [edit, setEdit] = useState(false), [to, setTo] = useState(0)
  const ask = useAsk()
  const sec = may(user, 'rules'), back = () => { reload(); vs.reload(); line.reload() }
  return <div className="stack"><div><p className="mono muted">{r.id}</p>{r.description && <p>{r.description}</p>}</div>
    {r.in_progress && <Alert type="info" content={<>版本 {r.in_progress.version} 正在测试台。<Link href={`#/rules/bench/${r.id}@${r.in_progress.version}`}>去查看</Link></>} />}
    {(sec || may(user, 'observe')) && <Space>{sec && <Button type="primary" onClick={() => setEdit(true)}>修改</Button>}
      {may(user, 'observe') && r.active && (r.mode !== 'observe' || r.overrides.length > 0) && <Button status="danger" onClick={() => ask({ title: '退回观察模式', action: '退回观察', danger: true, done: '已退回观察，几秒内在网关生效', impact: <p>「{r.name}」立即停止拦截，只记录。不需要审批，操作会留痕。已经拦截或放行的请求不受影响。</p>, run: async reason => { await api(`/api/rules/${r.id}/observe`, 'POST', { reason }); back() } })}>退回观察</Button>}</Space>}
    <Body r={r} />
    <Tabs><Tabs.TabPane key="v" title="版本"><Failed error={vs.error} /><List dataSource={vs.data ?? []} render={v => <List.Item key={v.version} extra={<Space direction="vertical" align="end">{v.report_id && <Link href={`#/rules/bench/${r.id}@${v.version}`}>测试报告</Link>}{sec && !v.active && v.activated_at && <Button size="small" onClick={() => setTo(v.version)}>回退到这里</Button>}</Space>}>
      <p><strong>版本 {v.version}</strong> {v.active ? '生效中' : v.activated_at ? '曾经生效' : ({ rejected: '被驳回', superseded: '没有生效' } as any)[v.stage] ?? '还在测试台'} <Mode v={v.doc.mode} /></p><p>{v.reason}</p><p className="muted">{v.source}，{v.author_name}，<Time v={v.created_at} />{v.approved_by && `，审批：${v.approved_by}`}</p></List.Item>} /></Tabs.TabPane>
      <Tabs.TabPane key="t" title="生效记录"><Failed error={line.error} /><Timeline>{(line.data ?? []).map(x => <Timeline.Item key={x.n}><p>{KINDS[x.kind]}，{x.version ? `版本 ${x.version}` : '撤下'}{x.batch && '（批量撤回）'}　<span className="muted"><Time v={x.ts} /></span></p><p className="muted">{x.actor_name}：{x.reason}</p></Timeline.Item>)}</Timeline></Tabs.TabPane></Tabs>
    {to > 0 && <Rollback id={r.id} version={to} onClose={() => setTo(0)} onDone={back} />}
    {edit && <Editor rule={r} onClose={() => setEdit(false)} onSaved={back} />}</div>
}

const SENT: Record<string, string> = { queued: '正在发送', sent: '已送达', failed: '发送失败', cancelled: '已取消' }
/** 审批单推给了谁、什么时候会转给下一位。 */
function Progress({ a }: { a: any }) {
  return <div style={{ marginTop: 8 }}>{a.degraded ? <p className="caution">{a.now && `${a.now} ${a.user_name} 没有收到 IM 卡片：`}{a.degraded}。请在这里处理，时限 <Time v={a.deadline} /></p> : <p>已推送给{a.now} {a.user_name}。<Time v={a.deadline} /> 前没有处理，就{a.next ? <>转给 {a.next}</> : '按驳回处理'}</p>}
    <p className="muted">{a.deliveries.map((x: any, i: number) => <span key={i} title={x.error}>{i > 0 && '，'}{x.kind === 'mail' ? `${x.level}邮件` : `${x.level} ${x.user_name}`}：{x.result || SENT[x.status]}</span>)}</p></div>
}

function Changes({ user }: { user: User }) {
  const { data, error, reload } = useData<any[]>('/api/changes', 5000)
  const ask = useAsk()
  const STATE: Record<string, string> = { approved: '已通过', rejected: '已驳回', superseded: '已被新版本替代', timeout: '超时，按驳回处理' }
  if (!data) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</Card>
  const pend = data.filter(c => c.status === 'pending')
  const decide = (c: any, approve: boolean) => ask(c.kind ? { title: approve ? '通过' : '驳回', action: approve ? '通过' : '驳回', danger: approve && c.kind !== 'vendor', done: approve ? '已通过' : '已驳回', impact: <p>{c.title}。{approve ? '通过后立即生效。' : '维持现状。'}</p>, run: async comment => { await api(`/api/changes/${c.id}/decision`, 'POST', { approve, comment }); reload() } } : { title: approve ? '通过并生效' : '驳回', action: approve ? '通过' : '驳回', danger: approve && c.new.mode === 'block', done: approve ? '已通过，几秒内在网关生效' : '已驳回',
    impact: <p>「{c.rule_name}」版本 {c.version}{approve ? '会立即生效' : '不会生效，当前版本不变'}。{approve && c.new.mode === 'block' && '这条规则会开始真正拦截。'}</p>, run: async comment => { await api(`/api/changes/${c.id}/decision`, 'POST', { approve, comment }); reload() } })
  return <><Failed error={error} retry={reload} />{pend.length === 0 && <Card><Empty description="没有等待审批的变更" /></Card>}
    {pend.filter(c => c.kind).map(c => { const can = may(user, 'approval') && !c.banned.includes(user.id) && (!c.approval || !c.only.length || c.only.includes(user.id))
      return <Card key={c.id}><Title extra={can && <Space><Button onClick={() => decide(c, false)}>驳回</Button><Button type="primary" onClick={() => decide(c, true)}>通过</Button></Space>}>{c.kind_label}：{c.title.replace(/^[^：]+：/, '')}</Title>
        <p>{c.reason}</p><p className="muted">{c.author_name} 提交于 <Time v={c.created_at} />{!can && (c.banned.includes(user.id) ? '。提交人和当事人不能审批。' : '。等待流程审批人处理。')}</p>{c.approval && <Progress a={c.approval} />}<div style={{ marginTop: 12 }}><Facts rows={c.facts} /></div></Card> })}
    {pend.filter(c => !c.kind).map(c => { const mine = may(user, 'approval') && c.author !== user.id && c.version_author !== user.id && (!c.approval || !c.only.length || c.only.includes(user.id))
      return <Card key={c.id}><Title extra={mine && <Space><Button onClick={() => decide(c, false)}>驳回</Button><Button type="primary" onClick={() => decide(c, true)}>通过</Button></Space>}>{c.rule_name}　版本 {c.version}</Title>
        <p>{c.reason}</p><p className="muted">{c.author_name} 提交于 <Time v={c.created_at} />{!mine && (may(user, 'approval') && c.author !== user.id && c.version_author !== user.id ? '。这张单走 IM 审批，只有审批链上的人能处理。' : '。等待流程审批人处理，修改人不能审批自己的变更。')}</p>{c.approval && <Progress a={c.approval} />}
        <div className="compare">{c.old && <div><Typography.Title heading={6}>现在</Typography.Title><Body r={c.old} /></div>}<div><Typography.Title heading={6}>{c.old ? '改为' : '新规则（现在没有这条）'}</Typography.Title><Body r={c.new} /></div></div>
        <Typography.Title heading={6}>测试依据</Typography.Title>
        <Facts rows={[['沙箱测试', c.report ? <>{c.report.status === 'passed' ? '通过' : '没有通过'}，{c.report.total} 条样本，应拦的拦住 {percent(c.report.hit_rate)}，误拦 {percent(c.report.false_rate)}。<Link href={`#/rules/bench/${c.rule_id}@${c.version}`}>看报告</Link>{c.report.waive.map((w: any) => <p key={w.id} className="caution">豁免 {w.id}：{w.reason}</p>)}</> : '没有报告'],
          ['影子运行', !c.shadow ? '没有运行' : c.shadow.evaluated === 0 ? <span className="caution">还没有相关请求经过，没有参考数据</span> : `看过 ${c.shadow.evaluated} 次请求，生效后会拦 ${c.shadow.stop + c.shadow.confirm} 次，其中新增拦截 ${c.shadow.new_stop}、新增放行 ${c.shadow.new_pass}`], ...(c.shadow?.evaluated && c.shadow_short ? [['提醒', <span className="caution">{c.shadow_short}</span>]] as any : [])]} /></Card> })}
    <Card><Title>处理过的</Title><Table rowKey="id" data={data.filter(c => c.status !== 'pending')} pagination={pages(10, true)} scroll={{ x: 640 }} noDataElement="还没有处理过的变更。" columns={[{ title: '事项', render: (_, c: any) => <>{c.rule_name}<div className="muted">{c.kind_label ?? '规则变更'}</div></> }, { title: '版本', dataIndex: 'version' }, { title: '结果', dataIndex: 'status', render: v => STATE[v] }, { title: '修改人', dataIndex: 'author_name' }, { title: '审批人', dataIndex: 'decided_name' }, { title: '在哪里审批', render: (_, c: any) => c.status !== 'approved' && c.status !== 'rejected' ? '' : c.approval?.reference ? <>IM<div className="mono muted">{c.approval.reference}</div></> : '控制台' }, { title: '时间', dataIndex: 'decided_at', render: v => <Time v={v} /> }]} /></Card></>
}

const FIELDS: SearchField[] = [['name|id', '规则'], ['checkpoint', '检查点', Object.fromEntries(CHECKPOINTS.map(([c, l]) => [c, `${c} ${l}`]))], ['kind', '类型', KIND], ['mode', '模式', MODE]]

export function Rules({ user, arg }: { user: User; arg: string }) {
  const { data, error, reload } = useData<any[]>('/api/rules', 5000)
  const [creating, setCreating] = useState(false), [revoking, setRevoking] = useState(false), [q, setQ] = useState<any>({})
  const ask = useAsk(), rollout = useData<any>(may(user, 'rollout', 'view') ? '/api/rollout' : null).data
  if (arg === 'changes') return <Changes user={user} />
  if (arg === 'bench' || arg.startsWith('bench/')) return <Bench user={user} arg={arg.slice(6)} />
  if (!data) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const sel = data.find(r => r.id === arg), on = data.filter(r => r.active && (r.mode !== 'observe' || r.overrides.length)), sec = may(user, 'rules')
  return <Card><Title>规则</Title>{rollout && rollout.stage !== 'enforce' && <Alert type="warning" style={{ marginBottom: 16 }} content={<>现在的上线阶段是“{rollout.stages[rollout.stage]}”，设成阻断的规则{rollout.stage === 'observe' ? '也只记录' : `只对 ${rollout.apps.join('、')} 拦截`}。<Link href="#/rollout">去看上线进度</Link></>} />}<Search fields={FIELDS} onSearch={setQ} />
    <div className="toolbar"><Space wrap>{sec && <Button type="primary" icon={<IconPlus />} onClick={() => setCreating(true)}>新建规则</Button>}{sec && <Button onClick={() => setRevoking(true)}>按时间撤回</Button>}</Space>
      {may(user, 'observe') && on.length > 0 && <Button status="danger" onClick={() => ask({ title: '全部退回观察模式', action: '全部退回观察', danger: true, done: '全部规则已退回观察', impact: <p>{on.length} 条规则立即停止拦截和告警，只记录。已封禁的服务、工具和已冻结的 Agent 不受影响。用于业务受影响时快速止损。</p>, run: async reason => { await api('/api/rules/observe-all', 'POST', { reason }); reload() } })}>全部退回观察</Button>}</div>
    <Failed error={error} retry={reload} />
    <Table rowKey="id" data={data.filter(r => match(r, q, FIELDS)).sort((a, b) => a.checkpoint.localeCompare(b.checkpoint))} pagination={pages(20)} scroll={{ x: 980 }} noDataElement="没有符合条件的规则。" onRow={openRow(r => { location.hash = `#/rules/${r.id}` })} columns={[
      { title: '检查点', dataIndex: 'checkpoint', width: 130, render: v => `${v} ${CHECKPOINTS.find(c => c[0] === v)?.[1]}` }, { title: '规则', render: (_, r: any) => <><strong>{r.name}</strong>{!r.active && <div className="caution">没有生效</div>}{r.in_progress && <div className="caution">版本 {r.in_progress.version} 在测试台</div>}{!r.enabled && <div className="muted">已停用</div>}</> }, { title: '类型', dataIndex: 'kind', width: 110, render: v => KIND[v] },
      { title: '模式', render: (_, r: any) => <><Mode v={r.mode} />{r.overrides.map((o: any, i: number) => <div key={i} className="muted" style={{ marginTop: 4 }}>{[...o.apps, ...o.tools].join('、')} <Mode v={o.mode} /></div>)}</> }, { title: '7 天命中', dataIndex: 'hits', width: 110, sorter: (a: any, b: any) => a.hits - b.hits }, { title: '其中已拦截', dataIndex: 'enforced', width: 110 }, { title: '误拦', dataIndex: 'false_positives', width: 80 }, { title: '版本', dataIndex: 'version', width: 80 }]} />
    <Panel title={sel?.name} open={!!sel} onClose={() => { location.hash = '#/rules' }}>{sel && <Detail key={sel.id} r={sel} user={user} reload={reload} />}</Panel>
    {revoking && <Revoke onClose={() => setRevoking(false)} onDone={reload} />}
    {creating && <Editor rule={{ kind: 'tool_grant', checkpoint: 'C2', mode: 'observe', severity: 'medium', enabled: true, action: 'log', overrides: [] }} onClose={() => setCreating(false)} onSaved={reload} />}</Card>
}
