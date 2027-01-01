import { Alert, Badge, Button, Card, Empty, Form, Input, InputNumber, InputTag, Link, Modal, Radio, Select, Skeleton, Space, Switch, Table, Tag, Typography } from '@arco-design/web-react'
import { IconArrowDown, IconArrowUp, IconDelete, IconPlus } from '@arco-design/web-react/icon'
import { useState } from 'react'
import { type User, api, can, may, useData } from '../api'
import { Facts, Failed, Time, Title, options, useAsk, useToast } from '../ui'

const KIND: Record<string, string> = { feishu: '飞书', dingtalk: '钉钉', wecom: '企业微信', teams: 'Teams', generic: '其他（通用接口）' }
type Field = [key: string, label: string, hint?: string, callbackOnly?: boolean]
// 每家 IM 要填什么。带 _ref 的只填凭据引用
const FIELDS: Record<string, Field[]> = {
  feishu: [['app_id', 'App ID', '如 cli_ 开头'], ['secret_ref', 'App Secret'], ['key_ref', 'Encrypt Key', '', true], ['token_ref', 'Verification Token', '', true], ['url', '接口地址', '默认 https://open.feishu.cn，国际版填 https://open.larksuite.com']],
  dingtalk: [['app_id', 'AppKey'], ['secret_ref', 'AppSecret'], ['template_id', '卡片模板 ID', '在钉钉卡片平台做好的模板'], ['route_key', '回调路由键', '注册回调地址时填的 callbackRouteKey', true], ['key_ref', '回调签名密钥', '注册回调地址时填的 apiSecret', true]],
  wecom: [['app_id', '企业 ID', '如 ww 开头'], ['agent_id', '应用 AgentId'], ['secret_ref', '应用 Secret'], ['token_ref', '回调 Token', '', true], ['key_ref', '回调 EncodingAESKey', '', true]],
  teams: [['app_id', '机器人 App ID'], ['tenant', '租户 ID'], ['secret_ref', '机器人密钥'], ['url', '服务地址', '默认 https://smba.trafficmanager.net/teams']],
  generic: [['url', '推送地址', '平台把卡片推到这里'], ['secret_ref', '签名密钥', '推送和回调共用']],
}
const OPTIONAL = new Set(['feishu.url', 'teams.url'])
const WHO: Record<string, string> = { feishu: 'open_id（ou_ 开头）或 user_id', dingtalk: 'userId', wecom: '企业微信账号', teams: 'Entra 对象 ID', generic: '对方系统里的账号' }

function State({ s }: { s?: any }) {
  return !s?.status ? <Badge status="default" text="还没有试过" /> : s.status === 'ok' ? <Badge status="success" text="正常" /> : <><Badge status="error" text="中断" /><div className="danger">{s.error}</div></>
}

function Channels({ d, user, reload }: { d: any; user: User; reload: () => void }) {
  const [edit, setEdit] = useState<any>(null), [error, setError] = useState(''), [busy, setBusy] = useState(''), [form] = Form.useForm()
  const toast = useToast(), ask = useAsk(), sys = may(user, 'channels'), kind = Form.useWatch('kind', form) ?? edit?.kind ?? 'feishu', mode = Form.useWatch('mode', form) ?? edit?.mode ?? 'card'
  const id = Form.useWatch('id', form) ?? edit?.id
  const open = (c: any) => { setError(''); setEdit(c) }
  async function save() {
    let v: any
    try { v = await form.validate() } catch { return }
    setBusy('save')
    try { await api(`/api/im-channels/${edit.id ?? v.id}`, 'PUT', { ...v, id: undefined }); toast('已保存，请给自己发一张测试卡片'); setEdit(null); reload() } catch (e) { setError((e as Error).message) } finally { setBusy('') }
  }
  const check = async (c: any) => { setBusy(c.id); try { const r = await api(`/api/im-channels/${c.id}/check`, 'POST'); toast(r.detail, r.ok); reload() } catch (e) { toast((e as Error).message, false) } finally { setBusy('') } }
  return <Card><Title extra={sys && <Button type="primary" icon={<IconPlus />} onClick={() => open({})}>接入 IM</Button>}>接入的 IM</Title>
    <Table rowKey="id" data={d.channels} pagination={false} scroll={{ x: 820 }} noDataElement={<Empty description={sys ? '还没有接入 IM，规则审批只能在控制台处理' : '还没有接入 IM，由系统管理员添加'} />} columns={[
      { title: '名称', render: (_, c: any) => <><strong>{c.name}</strong><div className="muted">{KIND[c.kind]}</div></> }, { title: '审批方式', dataIndex: 'mode', width: 130, render: v => v === 'card' ? '在卡片里点' : '点链接进控制台' },
      { title: '推送', width: 200, render: (_, c: any) => <State s={c.state} /> },
      { title: '按钮回调', width: 210, render: (_, c: any) => c.mode === 'link' ? <span className="muted">不使用</span> : <>{c.state?.callback_at ? <>测通于 <Time v={c.state.callback_at} /></> : <span className="caution">还没有测通</span>}{c.state?.bad_at && <div className="caution">最近一次验签失败 <Time v={c.state.bad_at} />，{c.state.bad_reason}</div>}</> },
      ...(sys ? [{ title: '操作', width: 220, render: (_: any, c: any) => <><Button type="text" size="small" loading={busy === c.id} onClick={() => check(c)}>检查</Button><Button type="text" size="small" onClick={() => open(c)}>编辑</Button>
        <Button type="text" size="small" status="danger" onClick={() => ask({ title: `删除 ${c.name}`, action: '删除', danger: true, needReason: false, done: '已删除', impact: <p>所有人在这个 IM 上的绑定一起删除。还有审批或通知在用时不能删。</p>, run: async () => { await api(`/api/im-channels/${c.id}`, 'DELETE'); reload() } })}>删除</Button></> }] : [])]} />
    {edit && <Modal visible title={edit.id ? `编辑 ${edit.name}` : '接入 IM'} okText="保存" confirmLoading={busy === 'save'} onOk={save} onCancel={() => setEdit(null)} style={{ width: 720, maxWidth: '94vw' }} unmountOnExit>
      <Form form={form} layout="vertical" className="two" initialValues={{ kind: 'feishu', mode: 'card', ...edit }}>
        <Form.Item label="IM" field="kind"><Select options={options(KIND)} disabled={!!edit.id} /></Form.Item><Form.Item label="名称" field="name" rules={[{ required: true, message: '请填写名称' }]}><Input placeholder="如 集团飞书" /></Form.Item>
        {!edit.id && <Form.Item label="编号" field="id" extra="写在回调地址里，保存后不能改" rules={[{ required: true, message: '请填写编号' }, { match: /^[a-z0-9][a-z0-9_-]{0,31}$/, message: '用小写字母、数字、横线和下划线' }]}><Input placeholder="如 corp-feishu" /></Form.Item>}
        <Form.Item label="审批方式" field="mode" extra={mode === 'card' ? 'IM 云端要能访问下面的回调地址' : '卡片只带链接，审批人登录控制台处理'}><Radio.Group type="button" options={[{ value: 'card', label: '在卡片里点' }, { value: 'link', label: '点链接进控制台' }]} /></Form.Item>
        {FIELDS[kind].filter(f => mode === 'card' || !f[3]).map(([k, label, hint]) => <Form.Item key={kind + k} field={k} label={k.endsWith('_ref') ? `${label}${/[A-Za-z]$/.test(label) ? ' ' : ''}的凭据引用` : label} extra={hint} rules={OPTIONAL.has(`${kind}.${k}`) ? [] : [{ required: true, message: `请填写${label}` }]}><Input placeholder={k.endsWith('_ref') ? 'vault:连接器/路径#字段，或 env:变量名' : undefined} className={k.endsWith('_ref') ? 'mono' : ''} /></Form.Item>)}</Form>
      {mode === 'card' && <p>回调地址：{d.console_url ? <Typography.Text copyable className="mono">{`${d.console_url}/im/${id || '编号'}/callback`}</Typography.Text> : <span className="mono">{`https://控制台地址/im/${id || '编号'}/callback`}</span>}</p>}
      {edit.id && <p className="muted" style={{ marginTop: 8 }}>改了应用、地址或密钥引用后，每个人都要重新绑定，绑定前只能收到不带按钮的卡片。</p>}<Failed error={error} /></Modal>}</Card>
}

function Bindings({ d, user, reload }: { d: any; user: User; reload: () => void }) {
  const [channel, setChannel] = useState<string>(), [im, setIm] = useState(''), [sent, setSent] = useState<any>(null), [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const ask = useAsk(), now = d.channels.find((c: any) => c.id === (channel ?? d.channels[0]?.id)), name = (id: string) => d.channels.find((c: any) => c.id === id)?.name ?? id
  const mine = d.bindings.find((b: any) => b.user_id === user.id && b.channel === now?.id), fresh = sent && mine && mine.bound_at !== sent.before
  async function send() {
    setError(''); setBusy(true)
    const before = mine?.bound_at  // 和服务端上一次的绑定时间比，不看本机时钟
    try { const r = await api(`/api/im-channels/${now.id}/test`, 'POST', { im_user: im.trim() }); setSent({ before, mode: r.mode }); reload() } catch (e) { setSent(null); setError((e as Error).message) } finally { setBusy(false) }
  }
  return <Card><Title>IM 账号绑定</Title>{now && <><p className="muted" style={{ marginBottom: 12 }}>{can(user, 'approver') ? '绑定后才能收到审批卡片。' : '绑定后可以收到提醒。'}给自己发一张测试卡片，在 IM 里点“收到”就完成绑定，别人不能代你绑定。</p>
    <div className="toolbar"><Space wrap>{d.channels.length > 1 && <Select value={now.id} onChange={v => { setChannel(v); setSent(null) }} options={d.channels.map((c: any) => ({ value: c.id, label: c.name }))} style={{ width: 180 }} />}
      <Input value={im} onChange={setIm} placeholder={`你的${WHO[now.kind]}`} aria-label="你的 IM 账号" style={{ width: 280 }} onPressEnter={() => im.trim() && send()} /><Button type="primary" loading={busy} disabled={!im.trim()} onClick={send}>发测试卡片给自己</Button></Space></div>
    {sent && <Alert style={{ marginBottom: 16 }} type={fresh ? 'success' : 'info'} content={fresh ? '绑定成功。' : '卡片已发出，请到 IM 里点“收到”。'} />}<Failed error={error} /></>}
    <Table rowKey={(r: any) => `${r.channel}|${r.user_id}`} data={d.bindings} pagination={false} scroll={{ x: 760 }} noDataElement={<Empty description="还没有人绑定" />} columns={[{ title: '人员', render: (_, b: any) => <>{b.user_name}<div className="mono muted">{b.user_id}</div></> }, { title: 'IM', render: (_, b: any) => <>{name(b.channel)}<div className="mono muted">{b.im_user}</div></> },
      { title: '可以审批', width: 190, render: (_, b: any) => !b.approver ? <span className="muted">不是流程审批人</span> : b.proven ? <Tag size="small" color="green">可以在卡片里审批</Tag> : <Tag size="small" color="orange">只收链接</Tag> }, { title: '绑定时间', dataIndex: 'bound_at', width: 150, render: v => <Time v={v} /> },
      { title: '操作', width: 90, render: (_, b: any) => (b.user_id === user.id || (may(user, 'channels') || may(user, 'routing'))) && <Button type="text" size="small" status="danger" onClick={() => ask({ title: `解除 ${b.user_name} 的绑定`, action: '解除', danger: true, needReason: false, done: '已解除', impact: <p>{b.user_name} 不再收到卡片，已经发出去的卡片也不能再用来审批。</p>, run: async () => { await api(`/api/im-channels/${b.channel}/bindings/${encodeURIComponent(b.user_id)}`, 'DELETE'); reload() } })}>解除</Button> }]} /></Card>
}

/** 审批顺序：从上往下推送，可以上下移动。 */
function Levels({ value = [], onChange, people, disabled }: { value?: any[]; onChange?: (v: any[]) => void; people: any[]; disabled?: boolean }) {
  const set = (v: any[]) => onChange?.(v), move = (i: number, j: number) => { const v = [...value]; [v[i], v[j]] = [v[j], v[i]]; set(v) }
  return <div>{value.map((x, i) => <div key={i} className="level"><span className="num muted">{i + 1}</span><Input value={x.title} disabled={disabled} maxLength={30} aria-label={`第 ${i + 1} 位的称呼`} placeholder="如 A 岗" onChange={t => set(value.map((y, k) => k === i ? { ...y, title: t } : y))} />
    <Select value={x.user_id || undefined} disabled={disabled} aria-label={`第 ${i + 1} 位审批人`} placeholder="选一位已绑定的审批人" onChange={u => set(value.map((y, k) => k === i ? { ...y, user_id: u } : y))}
      options={[...people.map(p => ({ value: p.user_id, label: p.user_name, disabled: value.some((y, k) => k !== i && y.user_id === p.user_id) })), ...(x.user_id && !people.some(p => p.user_id === x.user_id) ? [{ value: x.user_id, label: `${x.user_id}（绑定已解除）` }] : [])]} />
    {!disabled && <span><Button type="text" icon={<IconArrowUp />} aria-label="上移" disabled={i === 0} onClick={() => move(i, i - 1)} /><Button type="text" icon={<IconArrowDown />} aria-label="下移" disabled={i === value.length - 1} onClick={() => move(i, i + 1)} /><Button type="text" status="danger" icon={<IconDelete />} aria-label="移除" onClick={() => set(value.filter((_, k) => k !== i))} /></span>}</div>)}
    {!disabled && value.length < 5 && <Button type="dashed" icon={<IconPlus />} onClick={() => set([...value, { title: ['主负责人', 'A 岗', 'B 岗'][value.length] ?? '', user_id: '' }])}>加一位</Button>}</div>
}

function Route({ d, user, reload }: { d: any; user: User; reload: () => void }) {
  const [form] = Form.useForm(), [error, setError] = useState(''), [busy, setBusy] = useState(false), toast = useToast(), sec = may(user, 'routing'), v = d.rule_change
  const channel = Form.useWatch('channel', form) ?? v?.channel ?? d.channels[0]?.id, on = Form.useWatch('enabled', form) ?? v?.enabled ?? false
  const people = d.bindings.filter((b: any) => b.channel === channel && b.approver)
  async function save() {
    let x: any
    try { x = await form.validate() } catch { return }
    setBusy(true); setError('')
    try { await api('/api/approval-settings/rule_change', 'PUT', { channel, levels: v?.levels ?? [], ...x }); toast('已保存，对之后提交的审批生效'); reload() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  if (!d.channels.length) return null
  return <Card><Title>规则生效的审批</Title><Form form={form} layout="vertical" disabled={!sec} initialValues={{ enabled: false, channel, timeout_minutes: 60, cc: [], levels: [{ title: '主负责人', user_id: '' }], directory_check: false, ...v }} style={{ maxWidth: 720 }}>
    <Form.Item label="推送到 IM" field="enabled" triggerPropName="checked" extra={on ? undefined : '关闭时只在控制台审批，没有时限'}><Switch /></Form.Item>
    {on && <><Form.Item label="走哪个 IM" field="channel"><Select options={d.channels.map((c: any) => ({ value: c.id, label: c.name }))} /></Form.Item>
      <Form.Item label="审批顺序" field="levels" extra="从第一位开始推送，超时没处理再推给下一位。轮到规则的修改人或提交人时自动跳过。" rules={[{ validator: (x, cb) => cb(!x?.length ? '至少要有一位审批人' : x.some((y: any) => !y.title?.trim() || !y.user_id) ? '每一位都要填称呼、选人' : undefined) }]}><Levels people={people} disabled={!sec} /></Form.Item>
      {people.length === 0 && <Alert type="warning" style={{ marginBottom: 20 }} content="这个 IM 上还没有绑定好的流程审批人。请审批人登录后，在下面绑定自己的 IM 账号。" />}
      <Form.Item label="每一位的时限" field="timeout_minutes" extra="最后一位也超时，按驳回处理"><InputNumber min={5} max={10080} suffix="分钟" style={{ width: 200 }} /></Form.Item>
      <Form.Item label="邮件抄送" field="cc" extra={d.mail.configured ? '只通知，不能用邮件审批。回车添加多个。' : '还没有配置邮件服务器'}><InputTag allowClear saveOnBlur placeholder="security@example.com" disabled={!sec || !d.mail.configured} /></Form.Item>
      <Form.Item label="增强校验" field="directory_check" triggerPropName="checked" extra="收到结果时，再核对审批人在身份系统同步来的员工目录里，而且在职"><Switch /></Form.Item></>}</Form>
    <Failed error={error} />{sec && <Button type="primary" loading={busy} onClick={save}>保存</Button>}</Card>
}

function Notice({ d, user, reload }: { d: any; user: User; reload: () => void }) {
  const [form] = Form.useForm(), [error, setError] = useState(''), [busy, setBusy] = useState(false), toast = useToast(), sec = may(user, 'routing'), channel = Form.useWatch('channel', form) ?? d.notice?.channel ?? ''
  async function save() {
    let x: any
    try { x = await form.validate() } catch { return }
    setBusy(true); setError('')
    try { await api('/api/approval-settings/notice', 'PUT', { ...x, channel: x.channel ?? '', users: x.channel ? x.users : [] }); toast('已保存'); reload() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return <Card><Title>提醒负责人</Title><p className="muted" style={{ marginBottom: 16 }}>凭据到期、孤儿身份、发现明文密钥、通道中断这几类事。负责人在员工目录里有邮箱时发给本人，找不到时发给下面的默认收件人。</p>
    <Form form={form} layout="vertical" disabled={!sec} initialValues={{ enabled: true, channel: '', users: [], emails: [], ...d.notice }} style={{ maxWidth: 720 }}>
      <Form.Item label="发送提醒" field="enabled" triggerPropName="checked"><Switch /></Form.Item>
      <Form.Item label="IM" field="channel"><Select allowClear placeholder="不发 IM" options={[{ value: '', label: '不发 IM' }, ...d.channels.map((c: any) => ({ value: c.id, label: c.name }))]} /></Form.Item>
      {channel && <Form.Item label="默认收件人（IM）" field="users"><Select mode="multiple" placeholder="选已绑定的人" options={d.bindings.filter((b: any) => b.channel === channel).map((b: any) => ({ value: b.user_id, label: b.user_name }))} /></Form.Item>}
      <Form.Item label="默认收件人（邮件）" field="emails" extra={d.mail.configured ? undefined : '还没有配置邮件服务器'}><InputTag allowClear saveOnBlur placeholder="ops@example.com" disabled={!sec || !d.mail.configured} /></Form.Item></Form>
    <Failed error={error} />{sec && <Button type="primary" loading={busy} onClick={save}>保存</Button>}</Card>
}

function Mail({ d, user }: { d: any; user: User }) {
  const [to, setTo] = useState(''), [busy, setBusy] = useState(false), [error, setError] = useState(''), toast = useToast()
  const send = async () => { setBusy(true); setError(''); try { await api('/api/mail/test', 'POST', { to: to.trim() }); toast('已发出，请查收') } catch (e) { setError((e as Error).message) } finally { setBusy(false) } }
  return <Card><Title>邮件</Title><Facts rows={[['邮件服务器', d.mail.configured ? <span className="mono">{d.mail.host}</span> : <span className="caution">没有配置，不能抄送，也不能在 IM 中断时改发邮件</span>], ...(d.mail.configured ? [['发件地址', <span className="mono">{d.mail.from}</span>], ['状态', <State s={d.mail.state} />]] as any : [])]} />
    <p className="muted" style={{ margin: '12px 0' }}>邮件服务器在部署配置里填（AIGS_SMTP_ 开头的几项），不在这里改。</p>
    {d.mail.configured && may(user, 'channels') && <Space wrap><Input value={to} onChange={setTo} placeholder="收件邮箱" aria-label="收件邮箱" style={{ width: 280 }} /><Button loading={busy} disabled={!to.trim()} onClick={send}>发测试邮件</Button></Space>}<Failed error={error} /></Card>
}

/** P-17 流程审批通道。 */
export function Settings({ user }: { user: User; arg: string }) {
  const { data: d, error, reload } = useData('/api/approval-settings', 5000)
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const p = { d, user, reload }
  return <><Failed error={error} retry={reload} /><Channels {...p} /><Route {...p} key={'r' + !!d.rule_change + d.channels.length} /><Bindings {...p} /><Notice {...p} key={'n' + !!d.notice} /><Mail {...p} />
    <p className="muted" style={{ marginTop: 16 }}>每次推送、验签、升级和降级都有记录，见 <Link href="#/audit/approval">审计里的流程审批</Link>。</p></>
}
