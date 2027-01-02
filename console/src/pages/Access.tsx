import { Alert, Badge, Button, Card, Checkbox, DatePicker, Empty, Form, Input, InputNumber, InputTag, Link, Modal, Radio, Select, Skeleton, Switch, Table, Tabs, Tag, Tooltip } from '@arco-design/web-react'
import { IconLock, IconPlus } from '@arco-design/web-react/icon'
import { type ReactNode, useEffect, useState } from 'react'
import { type User, api, may, useData } from '../api'
import { Facts, Failed, Reason, Search, type SearchField, Time, Title, match, options, pages, useAsk, useToast } from '../ui'

export const ROLE: Record<string, string> = { operator: '操作员', sysadmin: '系统管理员', secadmin: '安全管理员', auditor: '审计管理员', superadmin: '受限超级管理员', approver: '流程审批人' }
const DOMAIN: Record<string, string> = { idc: 'IDC 机房', cloud: '云账号或 VPC', endpoint: '终端组', other: '其他' }

/** 填表、提交、显示错误，几个弹窗都一样。 */
export function Dialog({ title, ok = '保存', init, save, done, onClose, children, width = 640 }: { title: string; ok?: string; init?: any; save: (v: any) => Promise<unknown>; done: string; onClose: () => void; children: ReactNode | ((v: any) => ReactNode); width?: number }) {
  const [form] = Form.useForm(), [error, setError] = useState(''), [busy, setBusy] = useState(false), toast = useToast(), [v, setV] = useState<any>(init ?? {})
  async function submit() {
    let x: any
    try { x = await form.validate() } catch { return }
    setBusy(true); setError('')
    try { await save(x); toast(done); onClose() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return <Modal visible title={title} okText={ok} confirmLoading={busy} onOk={submit} onCancel={onClose} style={{ width, maxWidth: '94vw' }} unmountOnExit>
    <Form form={form} layout="vertical" initialValues={init} onValuesChange={(_, all) => setV({ ...all })}>{typeof children === 'function' ? children(v) : children}</Form><Failed error={error} /></Modal>
}
export const need = (message: string) => [{ required: true, message }]

// ---------- 角色分配（P-12） ----------

const STATE: Record<string, [string, any]> = { active: ['生效中', 'success'], expired: ['已到期', 'default'], revoked: ['已收回', 'default'] }

function Roles({ user }: { user: User }) {
  const { data: d, error, reload } = useData('/api/access', 10000), [adding, setAdding] = useState(false), [q, setQ] = useState<any>({}), ask = useAsk(), edit = may(user, 'access')
  if (!d) return <><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</>
  const dn = (id: string) => d.domains.find((x: any) => x.id === id)?.name ?? id, FIELDS: SearchField[] = [['user_name|user_id', '人员'], ['role', '角色', ROLE], ['state', '状态', { active: '生效中', expired: '已到期', revoked: '已收回' }]]
  const clash = d.people.filter((p: any) => p.clash)
  return <><Failed error={error} retry={reload} />
    {clash.length > 0 && <Alert type="warning" style={{ marginBottom: 16 }} content={clash.map((p: any) => <div key={p.id}>{p.name}：{p.clash}。请收回其中一个，身份系统里给的角色要到身份系统里改。</div>)} />}
    <Search fields={FIELDS} onSearch={setQ} />
    <div className="toolbar"><span>{edit && <Button type="primary" icon={<IconPlus />} onClick={() => setAdding(true)}>分配角色</Button>}</span></div>
    <Table rowKey="id" data={d.assignments.filter((a: any) => match(a, q, FIELDS))} pagination={pages()} scroll={{ x: 1000 }} noDataElement={<Empty description="还没有在这里分配过角色。现在大家的角色都来自身份系统，范围是全部。" />} columns={[
      { title: '人员', render: (_, a: any) => <>{a.user_name}<div className="mono muted">{a.user_id}</div></> }, { title: '角色', dataIndex: 'role', width: 130, render: v => ROLE[v] }, { title: '范围', render: (_, a: any) => a.domains ? a.domains.map(dn).join('、') : '全部' },
      { title: '有效期', width: 150, render: (_, a: any) => a.expires_at ? <Time v={a.expires_at} /> : '长期' }, { title: '状态', dataIndex: 'state', width: 100, render: v => <Badge status={STATE[v][1]} text={STATE[v][0]} /> }, { title: '分配人和原因', render: (_, a: any) => <>{a.granted_name}，<Time v={a.created_at} /><div className="muted">{a.reason}</div></> },
      ...(edit ? [{ title: '操作', width: 90, render: (_: any, a: any) => !(a.state === 'revoked') && a.user_id !== user.id && <Button type="text" size="small" status="danger" onClick={() => { const p = d.people.find((x: any) => x.id === a.user_id); ask({ title: `收回 ${a.user_name} 的${ROLE[a.role]}`, action: '收回', danger: true, done: '已收回，立即生效',
        impact: <p>{p?.idp_roles?.includes(a.role) ? <span className="caution">他在身份系统里也有这个角色。收回后以身份系统为准，范围变成全部。要彻底拿掉，请到身份系统里改。</span> : '收回后他不再有这个角色，已经打开的页面也会立即失去权限。'}记录会保留。</p>, run: async reason => { await api(`/api/access/assignments/${a.id}/revoke`, 'POST', { reason }); reload() } }) }}>收回</Button> }] : [])]} />
    <div style={{ marginTop: 24 }}><Title>登录过的人</Title></div>
    <Table rowKey="id" data={d.people} pagination={pages(10, true)} scroll={{ x: 760 }} columns={[{ title: '人员', render: (_, p: any) => <>{p.name}<div className="mono muted">{p.id}</div></> }, { title: '身份系统给的角色', render: (_, p: any) => p.idp_roles?.map((r: string) => ROLE[r]).join('、') || <span className="muted">没有</span> }, { title: '现在生效的角色', render: (_, p: any) => p.roles.map((r: string) => ROLE[r]).join('、') || <span className="muted">没有</span> }, { title: '最近登录', dataIndex: 'last_seen', width: 150, render: v => <Time v={v} /> }]} />
    {adding && <Dialog title="分配角色" ok="提交" done="已提交，等另一位受限超级管理员或审计管理员确认" onClose={() => setAdding(false)} init={{ role: 'operator', all: true, domains: [] }} save={async v => { await api('/api/access/assignments', 'POST', { user_id: v.user_id, role: v.role, domains: v.all || !d.scopable.includes(v.role) ? null : v.domains, expires_at: v.expires_at ? new Date(String(v.expires_at).replace(' ', 'T')).toISOString() : '', reason: v.reason }); reload() }}>{(v: any) => <>
      <Form.Item label="人员" field="user_id" extra="可以选登录过的人，也可以直接输入他在身份系统里的编号（令牌里的 sub）" rules={need('请选择或输入人员')}><Select showSearch allowCreate placeholder="姓名或编号" filterOption={(s, o: any) => `${o.props.value}${o.props.children}`.toLowerCase().includes(s.toLowerCase())} options={d.people.filter((p: any) => p.id !== user.id).map((p: any) => ({ value: p.id, label: `${p.name}（${p.id}）` }))} /></Form.Item>
      <Form.Item label="角色" field="role"><Select options={options(ROLE)} /></Form.Item>
      {d.scopable.includes(v.role) ? <><Form.Item label="范围" field="all"><Radio.Group type="button" options={[{ value: true, label: '全部' }, { value: false, label: '指定资源域' }]} /></Form.Item>{!v.all && <Form.Item field="domains" extra="只能看到和处理这些资源域里的资产、事件和审计。改规则、身份与令牌这类对全平台生效的功能用不了。" rules={need('请选资源域')}><Select mode="multiple" placeholder="选资源域" options={d.domains.map((x: any) => ({ value: x.id, label: x.name }))} /></Form.Item>}</> : <p className="muted" style={{ marginBottom: 20 }}>{ROLE[v.role]}管的是整个平台，没有范围限制。</p>}
      <Form.Item label="有效期" field="expires_at" extra="不填表示长期有效"><DatePicker showTime style={{ width: '100%' }} disabledDate={x => x.isBefore(Date.now() - 86400000)} /></Form.Item><Reason /></>}</Dialog>}</>
}

// ---------- 待确认的权限变更（P-12） ----------

const ASK: Record<string, [string, any]> = { pending: ['待确认', 'warning'], approved: ['已确认', 'success'], rejected: ['没有通过', 'default'], expired: ['过期作废', 'default'] }

function Requests({ user }: { user: User }) {
  const { data: d, error, reload } = useData<any[]>('/api/access/requests', 5000), ask = useAsk()
  if (!d) return <><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</>
  const decide = (r: any, approve: boolean, back = false) => ask({ title: approve ? '确认变更' : back ? '撤回申请' : '驳回申请', action: approve ? '确认' : back ? '撤回' : '驳回', danger: approve, needReason: !approve, done: approve ? '已确认，立即生效' : back ? '已撤回' : '已驳回',
    impact: <p>{r.summary}{approve ? '。确认后立即生效。' : '。这次变更不会生效。'}</p>, run: async comment => { await api(`/api/access/requests/${r.id}/decision`, 'POST', { approve, comment: comment ?? '' }); reload() } })
  return <><Failed error={error} retry={reload} /><p className="muted" style={{ marginBottom: 16 }}>分配角色、调整权限、新建租户，都由受限超级管理员提出，另一位受限超级管理员或审计管理员确认后生效。收回角色不用确认。7 天没人确认自动作废。</p>
    <Table rowKey="id" data={d} pagination={pages()} scroll={{ x: 900 }} noDataElement={<Empty description="没有申请" />} columns={[{ title: '内容', render: (_, r: any) => <>{r.summary}<div className="muted">{r.reason}</div></> }, { title: '发起', width: 190, render: (_, r: any) => <>{r.requested_name}，<Time v={r.created_at} /></> },
      { title: '状态', width: 200, render: (_, r: any) => <><Badge status={ASK[r.status][1]} text={ASK[r.status][0]} />{r.decided_name && <div className="muted">{r.decided_name}，<Time v={r.decided_at} /></div>}{r.comment && <div className="muted">{r.comment}</div>}</> },
      { title: '操作', width: 130, render: (_, r: any) => r.status === 'pending' && (r.requested_by === user.id ? <Button type="text" size="small" onClick={() => decide(r, false, true)}>撤回</Button> : r.target === user.id ? <span className="muted">要由别人确认</span> : <><Button type="text" size="small" onClick={() => decide(r, true)}>确认</Button><Button type="text" size="small" status="danger" onClick={() => decide(r, false)}>驳回</Button></>) }]} /></>
}

// ---------- 双人授权（P-12） ----------

const GRANT: Record<string, [string, any]> = { pending: ['待确认', 'warning'], active: ['生效中', 'success'], rejected: ['已驳回', 'default'], revoked: ['已收回', 'default'], expired: ['已失效', 'default'] }

function Unmask({ user }: { user: User }) {
  const { data: d, error, reload } = useData('/api/unmask', 5000), [adding, setAdding] = useState(false), ask = useAsk(), sec = user.roles.includes('secadmin'), aud = user.roles.includes('auditor')
  if (!d) return <><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</>
  const kept = d.apps.filter((a: any) => a.days > 0), name = (id: string) => d.apps.find((a: any) => a.id === id)?.name ?? id
  const decide = (g: any, approve: boolean) => ask({ title: approve ? '确认授权' : '驳回授权', action: approve ? '确认' : '驳回', danger: approve, needReason: !approve, done: approve ? '已确认，授权生效' : '已驳回', impact: <p>{approve ? `${g.viewer_name} 在 ${g.hours} 小时内可以查看 ${g.apps.map(name).join('、')} 的原文，每看一条都留记录。` : '这次授权不会生效。'}</p>, run: async reason => { await api(`/api/unmask/${g.id}/decision`, 'POST', { approve, comment: reason }); reload() } })
  return <><Failed error={error} retry={reload} /><p className="muted" style={{ marginBottom: 16 }}>提示词和工具参数默认只显示脱敏后的片段。要看原文，由安全管理员发起、审计管理员确认，两人都同意才生效，到期自动失效。</p>
    {kept.length === 0 && <Alert type="info" style={{ marginBottom: 16 }} content="现在没有应用保存原文，授权了也没有内容可看。先在“保存原文”里开启。" />}
    <div className="toolbar"><span>{sec && <Button type="primary" icon={<IconPlus />} disabled={!kept.length} onClick={() => setAdding(true)}>发起授权</Button>}</span></div>
    <Table rowKey="id" data={d.items} pagination={pages()} scroll={{ x: 1000 }} noDataElement={<Empty description="还没有授权记录" />} columns={[
      { title: '查看人', dataIndex: 'viewer_name', width: 100 }, { title: '范围', render: (_, g: any) => <>{g.apps.map(name).join('、')}{g.trace_id && <div className="mono muted">只看链路 {g.trace_id}</div>}</> }, { title: '事由', dataIndex: 'reason' }, { title: '状态', width: 190, render: (_, g: any) => <><Badge status={GRANT[g.status][1]} text={GRANT[g.status][0]} />{g.status === 'active' && <div className="muted">到 <Time v={g.expires_at} /></div>}{g.status === 'pending' && <div className="muted">确认后 {g.hours} 小时有效</div>}</> },
      { title: '发起和确认', width: 200, render: (_, g: any) => <>{g.requested_name} 发起，<Time v={g.created_at} />{g.decided_name && <div>{g.decided_name} {g.status === 'rejected' ? '驳回' : '确认'}，<Time v={g.decided_at} /></div>}</> }, { title: '已查看', dataIndex: 'views', width: 80, render: v => `${v} 次` },
      { title: '操作', width: 130, render: (_, g: any) => <>{g.status === 'pending' && aud && (g.viewer_id === user.id ? <span className="muted">要由另一位审计管理员确认</span> : <><Button type="text" size="small" onClick={() => decide(g, true)}>确认</Button><Button type="text" size="small" status="danger" onClick={() => decide(g, false)}>驳回</Button></>)}
        {(g.status === 'active' || g.status === 'pending' && sec) && <Button type="text" size="small" status="danger" onClick={() => ask({ title: '提前收回', action: '收回', danger: true, done: '已收回', impact: <p>{g.viewer_name} 立即不能再看原文，记录保留。</p>, run: async reason => { await api(`/api/unmask/${g.id}/revoke`, 'POST', { reason }); reload() } })}>收回</Button>}</> }]} />
    {adding && <Dialog title="发起未脱敏数据授权" ok="提交" done="已提交，等审计管理员确认" onClose={() => setAdding(false)} init={{ hours: 2, apps: [], trace_id: '' }} save={async v => { await api('/api/unmask', 'POST', { ...v, trace_id: (v.trace_id ?? '').trim() }); reload() }}>
      <Form.Item label="谁看" field="viewer_id" extra="只能是系统管理员、安全管理员或审计管理员。选审计管理员时，要由另一位审计管理员确认。" rules={need('请选查看人')}><Select showSearch options={d.viewers.map((p: any) => ({ value: p.id, label: p.name }))} /></Form.Item>
      <Form.Item label="看哪些应用" field="apps" rules={need('请选应用')}><Select mode="multiple" options={kept.map((a: any) => ({ value: a.id, label: `${a.id} ${a.name}` }))} /></Form.Item>
      <Form.Item label="只看一次任务" field="trace_id" extra="填审计里的链路编号，不填就能看这些应用的全部原文" rules={[{ match: /^\s*[0-9a-f]{0,64}\s*$/, message: '链路编号不正确' }]}><Input className="mono" /></Form.Item>
      <Form.Item label="时长" field="hours" extra="从确认时开始算"><InputNumber min={1} max={72} suffix="小时" style={{ width: 200 }} /></Form.Item><Reason label="事由" /></Dialog>}</>
}

function Originals({ user }: { user: User }) {
  const { data: d, error, reload } = useData('/api/masking', 10000), [edit, setEdit] = useState<any>(null), sec = may(user, 'masking')
  if (!d) return <><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</>
  return <><Failed error={error} retry={reload} /><p className="muted" style={{ marginBottom: 16 }}>默认不保存原文，只留脱敏片段和哈希。开启后，只保存命中规则的那几次请求，加密存放，到期自动删除，查看要先取得双人授权。开启前请先确认符合员工隐私告知的要求。</p>
    {!d.ready && <Alert type="warning" style={{ marginBottom: 16 }} content="还没有配置加密密钥，不能开启。请在部署配置里设 AIGS_ORIGINAL_KEY_REF。" />}
    <Table rowKey="id" data={d.apps} pagination={pages(20, true)} scroll={{ x: 600 }} columns={[{ title: '应用', render: (_, a: any) => <><strong>{a.id}</strong> {a.name}</> }, { title: '保存原文', render: (_, a: any) => a.days ? `保存 ${a.days} 天` : <span className="muted">不保存</span> }, { title: '现有', dataIndex: 'stored', render: v => `${v} 条` }, ...(sec ? [{ title: '操作', width: 90, render: (_: any, a: any) => <Button type="text" size="small" disabled={!d.ready} onClick={() => setEdit(a)}>设置</Button> }] : [])]} />
    {edit && <Dialog title={`${edit.name}：保存原文`} done="已保存，几秒内在网关生效" onClose={() => setEdit(null)} init={{ on: edit.days > 0, days: edit.days || 30 }} save={async v => { await api(`/api/masking/${edit.id}`, 'PUT', { days: v.on ? v.days : 0, reason: v.reason }); reload() }}>{(v: any) => <><Form.Item label="保存原文" field="on" triggerPropName="checked" extra={v.on ? undefined : '关闭后不再保存新的，已经存下的到原定日期删除'}><Switch /></Form.Item>{v.on && <Form.Item label="保存多久" field="days"><InputNumber min={1} max={90} suffix="天" style={{ width: 200 }} /></Form.Item>}<Reason /></>}</Dialog>}</>
}

/** 审计链路里的“查看原文”。内容只留在弹窗里，关掉就没了。 */
export function Original({ e, user }: { e: any; user: User }) {
  const [open, setOpen] = useState(false), [got, setGot] = useState<any>(null), [error, setError] = useState(''), [busy, setBusy] = useState(false), [form] = Form.useForm()
  const mine = useData<any[]>(open || !user.roles.some(r => ['sysadmin', 'secadmin', 'auditor'].includes(r)) ? null : '/api/unmask/mine', 15000)
  const ok = mine.data?.some(g => g.apps.includes(e.app_id) && (!g.trace_id || g.trace_id === e.trace_id))
  const close = () => { setOpen(false); setGot(null); setError('') }
  const look = async () => { let v: any; try { v = await form.validate() } catch { return } setBusy(true); setError(''); try { setGot(await api(`/api/events/${e.id}/original`, 'POST', { reason: v.reason.trim() })) } catch (x) { setError((x as Error).message) } finally { setBusy(false) } }
  return <>{ok || open ? <Button size="mini" icon={<IconLock />} onClick={() => setOpen(true)}>查看原文</Button> : <p className="muted">保存了加密的原文。{may(user, 'unmask', 'view') ? <Link href="#/settings/access/unmask">查看要先取得双人授权</Link> : '查看要先取得双人授权。'}</p>}
    <Modal visible={open} title="查看原文" onCancel={close} footer={got ? <Button type="primary" onClick={close}>关闭</Button> : undefined} okText="查看" confirmLoading={busy} onOk={look} style={{ width: 720, maxWidth: '94vw' }} unmountOnExit>
      {got ? <><Alert type="warning" content="这次查看已经记入审计。请不要截图或转发。" style={{ marginBottom: 16 }} /><div className="secret mono original">{got.text}</div>{got.cut && <p className="muted">内容过长，只保存了前 2 万字。</p>}<p className="muted" style={{ marginTop: 8 }}>这条原文 <Time v={got.expires_at} /> 自动删除</p></>
        : <><p style={{ marginBottom: 16 }}>这次查看会记下你的姓名、时间和理由，记录不能删除。</p><Form form={form} layout="vertical"><Reason label="查看理由" /></Form><Failed error={error} /></>}</Modal></>
}

// ---------- 权限分派与商用设置（P-14） ----------

const names = (x: any) => [...x.roles.map((r: string) => ROLE[r]), ...x.users].join('、')

function Perms({ user }: { user: User }) {
  const { data: d, error, reload } = useData('/api/access', 10000), [sel, setSel] = useState<any>(null), ask = useAsk(), edit = may(user, 'access')
  if (!d) return <><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</>
  const who = (id: string) => d.people.find((p: any) => p.id === id)?.name ?? id, same = (a: any, b: any) => JSON.stringify([[...a.roles].sort(), a.users]) === JSON.stringify([[...b.roles].sort(), b.users])
  const changed = (f: any) => !same(f.view, f.default.view) || !same(f.edit, f.default.edit), cell = (f: any, a: 'view' | 'edit') => !(a === 'view' ? f.has_view : f.has_edit || f.edit.roles.length) ? <span className="muted">不适用</span> : names({ roles: f[a].roles, users: f[a].users.map(who) }) || <span className="caution">没有人</span>
  return <><Failed error={error} retry={reload} /><div className="toolbar"><span className="muted">能变更的人也能查看。改动要由另一位受限超级管理员或审计管理员确认后才生效。</span>{edit && d.functions.some(changed) && <Button onClick={() => ask({ title: '恢复出厂配置', action: '恢复', danger: true, done: '已提交，等待确认', impact: <p>{d.functions.filter(changed).map((f: any) => f.label).join('、')} 会变回出厂配置。角色分配不受影响。</p>, run: async reason => { await api('/api/access/perms/reset', 'POST', { reason }); reload() } })}>恢复出厂配置</Button>}</div>
    <Table rowKey="id" data={d.functions} pagination={false} scroll={{ x: 900 }} columns={[{ title: '功能', render: (_, f: any) => <>{f.label}{changed(f) && <> <Tooltip content={`出厂配置：可查看 ${names(f.default.view) || '无'}；可变更 ${names(f.default.edit) || '无'}`}><Tag size="small" color="orange">已调整</Tag></Tooltip></>}{f.note && <div className="muted">{f.note}</div>}</> }, { title: '可查看', render: (_, f: any) => cell(f, 'view') }, { title: '可变更', render: (_, f: any) => cell(f, 'edit') },
      ...(edit ? [{ title: '操作', width: 90, render: (_: any, f: any) => f.locked ? <Tooltip content="关系到权限制衡，不能调整"><IconLock style={{ color: 'var(--color-text-3)' }} aria-label="不能调整" /></Tooltip> : <Button type="text" size="small" onClick={() => setSel(f)}>调整</Button> }] : [])]} />
    {sel && <Dialog title={`调整：${sel.label}`} ok="提交" done="已提交，等另一位受限超级管理员或审计管理员确认" onClose={() => setSel(null)} init={{ vr: sel.view.roles, vu: sel.view.users, er: sel.edit.roles, eu: sel.edit.users }} save={async v => { await api(`/api/access/perms/${sel.id}`, 'PUT', { ...(sel.has_view ? { view: { roles: v.vr ?? [], users: v.vu ?? [] } } : {}), ...(sel.has_edit ? { edit: { roles: v.er ?? [], users: v.eu ?? [] } } : {}), reason: v.reason }); reload() }}>
      {([['view', 'v', '可查看'], ['edit', 'e', '可变更']] as const).filter(([a]) => sel[`has_${a}`]).map(([a, k, l]) => <div key={a}><Form.Item label={`${l}的角色`} field={`${k}r`}><Checkbox.Group options={sel[`${a}_choices`].map((r: string) => ({ value: r, label: ROLE[r] }))} /></Form.Item>
        <Form.Item label={`${l}的指定人员`} field={`${k}u`} extra={a === 'edit' ? '指定人员不受资源域限制。审计管理员和受限超级管理员指定了也不能变更。' : undefined}><Select mode="multiple" allowCreate placeholder="可以不填" options={d.people.map((p: any) => ({ value: p.id, label: p.name }))} /></Form.Item></div>)}<Reason /></Dialog>}</>
}

const LICENCE: [string, string, string?][] = [['customer', '客户名称'], ['number', '许可证编号'], ['edition', '版本类型'], ['versions', '授权版本', '如 1.x'], ['expires_on', '到期日', '如 2027-12-31']]

function Commercial() {
  const { data: d, error, reload } = useData('/api/commercial', 15000), [edit, setEdit] = useState(false), ask = useAsk()
  if (!d) return <><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</>
  const days = d.licence.expires_on ? Math.ceil((+new Date(d.licence.expires_on) - Date.now()) / 86400000) : null
  const flip = (m: any, on: boolean) => ask({ title: `${on ? '开通' : '关闭'}${m.name}`, action: on ? '开通' : '关闭', danger: !on, done: on ? '已开通' : '已关闭', impact: <p>{on ? '相关菜单和接口立即可用。' : `${m.note}，这些菜单和接口立即关掉。已有的数据和正在生效的拦截不受影响。`}</p>, run: async reason => { await api('/api/commercial', 'PUT', { modules: { [m.id]: on, ...(m.id === 'identity' && !on ? { recycle: false } : {}) }, reason }); setTimeout(() => location.reload(), 600) } })
  return <><Failed error={error} retry={reload} />{days !== null && days <= 30 && <Alert type="warning" style={{ marginBottom: 16 }} content={days < 0 ? '许可证已经到期。防护不会因此停止，请尽快联系服务商续期。' : `许可证还有 ${days} 天到期。`} />}
    <Title extra={d.can_edit && <Button onClick={() => setEdit(true)}>修改</Button>}>许可证</Title><div style={{ marginBottom: 24 }}><Facts rows={LICENCE.map(([k, l]) => [l, d.licence[k] || <span className="muted">没有填</span>])} /></div>
    <Title>功能模块</Title><Table rowKey="id" data={d.modules} pagination={false} scroll={{ x: 600 }} noDataElement="没有开通的模块。" columns={[{ title: '模块', dataIndex: 'name', width: 180 }, { title: '包含', dataIndex: 'note' }, { title: '状态', width: 120, render: (_, m: any) => d.can_edit ? <Switch checked={m.on} checkedText="已开通" uncheckedText="未开通" onChange={v => flip(m, v)} aria-label={m.name} /> : '已开通' }]} />
    {edit && <Dialog title="修改许可证信息" done="已保存" onClose={() => setEdit(false)} init={d.licence} save={async v => { const { reason, ...licence } = v; await api('/api/commercial', 'PUT', { licence, reason }); reload() }}>{LICENCE.map(([k, l, hint]) => <Form.Item key={k} field={k} label={l} rules={k === 'expires_on' ? [{ match: /^(\d{4}-\d{2}-\d{2})?$/, message: '按 2027-12-31 这样填' }] : []}><Input placeholder={hint} /></Form.Item>)}<Reason /></Dialog>}</>
}

// ---------- 组织与资源域（P-11） ----------

function Domains({ user }: { user: User }) {
  const { data: d, error, reload } = useData('/api/domains', 10000), [edit, setEdit] = useState<any>(null), ask = useAsk(), sys = may(user, 'domains')
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</Card>
  const none = d.unassigned.apps + d.unassigned.servers, count = (n: any) => [n.apps && `${n.apps} 个应用`, n.agents && `${n.agents} 个 Agent`, n.servers && `${n.servers} 个 MCP 服务`].filter(Boolean).join('、') || <span className="muted">没有资产</span>
  return <Card><Title extra={sys && <Button type="primary" icon={<IconPlus />} onClick={() => setEdit({})}>新建资源域</Button>}>资源域</Title><Failed error={error} retry={reload} /><p className="muted" style={{ marginBottom: 16 }}>资产归到资源域之后，可以给人分配只管某几个资源域的角色。资产属于哪个资源域，在“资产”里编辑。</p>
    {none > 0 && <Alert type="warning" style={{ marginBottom: 16 }} content={<>还有 {count({ ...d.unassigned, agents: 0 })}没有归属，只有全部范围的人看得到。<Link href="#/assets/apps">去归属</Link></>} />}
    <Table rowKey="id" data={d.items} pagination={pages(20, true)} scroll={{ x: 760 }} noDataElement={<Empty description="还没有资源域" />} columns={[{ title: '名称', render: (_, x: any) => <>{x.name}<div className="mono muted">{x.id}</div></> }, { title: '类型', dataIndex: 'kind', width: 140, render: v => DOMAIN[v] }, { title: '负责人', render: (_, x: any) => x.owner ? <>{x.owner}{x.backups?.length > 0 && <div className="muted">接手：{x.backups.join('、')}</div>}</> : <span className="caution">没有</span> }, { title: '级别', width: 70, dataIndex: 'level' }, { title: '资产', render: (_, x: any) => count(x.count) }, { title: '说明', dataIndex: 'note' },
      ...(sys ? [{ title: '操作', width: 170, render: (_: any, x: any) => <><Button type="text" size="small" onClick={() => setEdit(x)}>编辑</Button><Button type="text" size="small" status="danger" onClick={() => ask({ title: `删除 ${x.name}`, action: '删除', danger: true, needReason: false, done: '已删除', impact: <p>还有资产或角色用到它时不能删除。</p>, run: async () => { await api(`/api/domains/${x.id}`, 'DELETE'); reload() } })}>删除</Button></> }] : [])]} />
    {edit && <Dialog title={edit.id ? `编辑 ${edit.name}` : '新建资源域'} done="已保存" onClose={() => setEdit(null)} init={{ kind: 'cloud', ...edit }} save={async v => { await api(`/api/domains/${edit.id ?? v.id}`, 'PUT', { name: v.name, kind: v.kind, note: v.note ?? '', owner: v.owner ?? '', backups: v.backups ?? [], level: v.level ?? '' }); reload() }}>
      {!edit.id && <Form.Item label="编号" field="id" rules={[...need('请填写编号'), { match: /^[a-z0-9][a-z0-9_-]{0,31}$/, message: '用小写字母、数字、横线和下划线' }]}><Input placeholder="如 hq-idc" /></Form.Item>}<Form.Item label="名称" field="name" rules={need('请填写名称')}><Input placeholder="如 总部机房" /></Form.Item><Form.Item label="类型" field="kind"><Select options={options(DOMAIN)} /></Form.Item><Form.Item label="主负责人" field="owner" extra="员工编号、邮箱或部门名。"><Input /></Form.Item><Form.Item label="接手的人" field="backups" extra="按顺序填 A 岗、B 岗，最多 3 个。负责人离职时自动移交。"><InputTag allowClear saveOnBlur tokenSeparators={[',', '，']} placeholder="输入后按回车" /></Form.Item><Form.Item label="最高数据级别" field="level" extra="给风险打分用。"><Select allowClear options={['L1', 'L2', 'L3', 'L4', 'L5'].map(value => ({ value, label: value }))} /></Form.Item><Form.Item label="说明" field="note"><Input /></Form.Item></Dialog>}</Card>
}

type Tab = [id: string, label: string, fn: string, view: (p: { user: User }) => ReactNode]
const ACCESS: Tab[] = [['roles', '角色分配', 'access', Roles], ['requests', '待确认的变更', 'access', Requests], ['unmask', '未脱敏数据授权', 'unmask', Unmask], ['originals', '保存原文', 'masking', Originals]]
const PERMS: Tab[] = [['table', '权限分派', 'access', Perms], ['commercial', '商用设置', 'commercial', Commercial]]

function Tabbed({ user, base, title, tabs, arg }: { user: User; base: string; title: string; tabs: Tab[]; arg: string }) {
  const mine = tabs.filter(t => may(user, t[2], 'view')), now = mine.find(t => t[0] === arg) ?? mine[0], V = now[3]
  useEffect(() => { if (arg && arg !== now[0]) location.replace(`#/settings/${base}/${now[0]}`) }, [arg])
  return <Card><Title>{title}</Title><Tabs activeTab={now[0]} onChange={k => { location.hash = `#/settings/${base}/${k}` }} style={{ marginBottom: 16 }}>{mine.map(([k, l]) => <Tabs.TabPane key={k} title={l} />)}</Tabs><V key={now[0]} user={user} /></Card>
}

/** P-11、P-12、P-14。 */
export function Access({ user, arg }: { user: User; arg: string }) {
  const [page, tab = ''] = arg.split('/')
  if (page === 'perms') return <Tabbed user={user} base="perms" title="权限分派与商用设置" tabs={PERMS} arg={tab} />
  if (page === 'access') return <Tabbed user={user} base="access" title="角色与授权" tabs={ACCESS} arg={tab} />
  return <Domains user={user} />
}
