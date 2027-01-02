import { Alert, Badge, Button, Card, Checkbox, Empty, Form, Input, InputNumber, InputTag, Modal, Select, Skeleton, Space, Switch, Table, Typography } from '@arco-design/web-react'
import { IconDelete, IconDownload, IconPlus, IconSync } from '@arco-design/web-react/icon'
import { useState } from 'react'
import { type User, api, download, may, useData } from '../api'
import { Identity } from './Identity'
import { DEST, Facts, Failed, Search, type SearchField, TIER, Time, Title, match, options, pages, useAsk, useToast } from '../ui'

const STATUS: Record<string, [string, any]> = { approved: ['已通过', 'success'], pending: ['待审核', 'warning'], blocked: ['已封禁', 'error'], active: ['正常', 'success'], suspended: ['已冻结', 'error'], retired: ['已下线', 'default'] }
const Status = ({ v }: { v: string }) => <Badge status={STATUS[v]?.[1] ?? 'default'} text={STATUS[v]?.[0] ?? v} />
const LABEL: Record<string, string> = { apps: '应用', agents: 'Agent', servers: 'MCP 服务', discovered: '待登记' }
const TEMPLATE = { external: '对外服务', internal: '内部办公', dev: '研发', saas: 'SaaS 内置' }
const FAILURE = { open: '放行并记录', closed: '拒绝' }

type Field = [key: string, label: string, kind?: 'bool' | 'list' | 'refs' | 'num' | Record<string, string>, hint?: string]
const FORMS: Record<string, Field[]> = {
  apps: [['id', '编号'], ['name', '名称'], ['owner', '负责人'], ['domain_id', '资源域'], ['data_level', '数据级别'], ['model', '所用模型'], ['template', '类型', TEMPLATE], ['destination', '输出去向', { employee: '内部员工', customer: '外部客户', saas: '第三方 SaaS' }],
    ['on_failure', '检测不可用时', FAILURE], ['upstream_base_url', '模型地址', undefined, '例如 https://模型服务/v1'], ['credential_ref', '模型凭据引用', undefined, 'env:变量名，或 vault:连接器/路径#字段'], ['allowed_sources', '允许的来源', 'list', 'IP 或网段，不填表示不限'], ['block_message', '拦截话术'], ['require_user_token', '必须带员工令牌', 'bool']],
  agents: [['id', '编号'], ['name', '名称'], ['app_id', '所属应用'], ['owner', '负责人'], ['domain_id', '资源域', undefined, '不填就跟着所属应用'], ['purpose', '用途'], ['client_id', '客户端身份', undefined, '身份系统里的 OAuth 客户端编号'], ['partner_id', '所属外部方', undefined, '外部方的编号，在“外部方”页登记。自己的 Agent 不填'], ['allowed_servers', '可用的 MCP 服务', 'list', '输入编号后按回车，不填表示不限'], ['data_level', '数据级别'], ['max_calls', '一次任务最多调用几次工具', 'num', '0 表示用统一的上限'], ['allowed_sources', '允许的来源', 'list', 'IP 或网段，不填表示不限'], ['credentials', '专用凭据（不填就用服务上登记的）', 'refs']],
  servers: [['id', '编号'], ['name', '名称'], ['owner', '负责人'], ['domain_id', '资源域'], ['upstream_url', '服务地址'], ['credential_ref', '凭据引用', undefined, 'env:变量名，或 vault:连接器/路径#字段'], ['credential_style', '凭据怎么交给后端', { bearer: 'Bearer 令牌', basic: '用户名和密码（Basic）', header: '指定的请求头' }], ['credential_header', '请求头名称', undefined, '只在选“指定的请求头”时用'],
    ['token_tier', '接入档位', TIER], ['audience', '子令牌的受众', undefined, '令牌交换时用，不填就用服务地址'], ['data_level', '数据级别'], ['external', '第三方提供', 'bool'], ['untrusted_content', '会返回网页、邮件等外部内容', 'bool'],
    ['on_failure', '读资源和模板时检测不可用', FAILURE]],
}
const DEFAULTS: Record<string, any> = { apps: { on_failure: 'open', template: 'internal', destination: 'employee' }, agents: {}, servers: { on_failure: 'open', token_tier: 'annotated', credential_style: 'bearer', credential_header: 'X-API-Key' } }
const REQUIRED = ['id', 'name', 'client_id', 'upstream_url']

/** Agent 访问各个服务时用的专用凭据引用。 */
function Refs({ value = {}, onChange = () => {} }: { value?: Record<string, string>; onChange?: (v: Record<string, string>) => void }) {
  const [rows, setRows] = useState<[string, string][]>(Object.entries(value))
  const set = (next: [string, string][]) => { setRows(next); onChange(Object.fromEntries(next.filter(([a, b]) => a.trim() && b.trim()).map(([a, b]) => [a.trim(), b.trim()]))) }
  return <>{rows.map(([s, r], i) => <div key={i} className="cond refs"><Input aria-label="服务编号" placeholder="服务编号" value={s} onChange={v => set(rows.map((x, n) => n === i ? [v, x[1]] : x))} /><Input aria-label="凭据引用" placeholder="vault:连接器/路径#字段" value={r} onChange={v => set(rows.map((x, n) => n === i ? [x[0], v] : x))} /><Button icon={<IconDelete />} aria-label="删除" onClick={() => set(rows.filter((_, n) => n !== i))} /></div>)}
    <Button type="dashed" icon={<IconPlus />} onClick={() => setRows([...rows, ['', '']])}>添加</Button></>
}

function Edit({ kind, item, domains, onClose, onSaved }: { kind: string; item: any; domains: any[]; onClose: () => void; onSaved: () => void }) {
  const [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const [form] = Form.useForm()
  const toast = useToast()
  async function save() {
    let v: any
    try { v = await form.validate() } catch { return }
    const body: any = {}
    for (const [k, , t] of FORMS[kind]) body[k] = t === 'bool' ? !!v[k] : t === 'list' ? v[k] ?? [] : t === 'refs' ? v[k] ?? {} : t === 'num' ? v[k] ?? 0 : String(v[k] ?? '').trim()
    setBusy(true)
    try { const r = await api(`/api/${kind}/${encodeURIComponent(body.id)}`, 'PUT', body); toast(r.pending?.length ? `已保存。${r.pending.join('、')}要等安全管理员确认后才改` : '已保存'); onSaved(); onClose() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return <Modal visible title={item.id ? `编辑 ${item.id}` : `新建${/^\w/.test(LABEL[kind]) ? ' ' : ''}${LABEL[kind]}`} okText="保存" confirmLoading={busy} onOk={save} onCancel={onClose} style={{ width: 720, maxWidth: '94vw' }}>
    <Form form={form} layout="vertical" initialValues={{ ...DEFAULTS[kind], ...item }} className="two">{FORMS[kind].map(([k, label, t, hint]) => <Form.Item key={k} field={k} label={label} className={t === 'refs' ? 'wide' : undefined} triggerPropName={t === 'bool' ? 'checked' : undefined} rules={REQUIRED.includes(k) ? [{ required: true, message: `请填写${label}` }] : []}>
      {t === 'refs' ? <Refs /> : t === 'bool' ? <Switch checkedText="是" uncheckedText="否" /> : t === 'list' ? <InputTag allowClear saveOnBlur tokenSeparators={[',', '，', ' ']} placeholder={hint} /> : t === 'num' ? <InputNumber min={0} max={100000} precision={0} placeholder={hint} /> : t ? <Select options={options(t)} /> : k === 'domain_id' ? <Select options={[{ value: '', label: hint ?? '还没有归属' }, ...domains.map(x => ({ value: x.id, label: x.name }))]} /> : <Input placeholder={hint} disabled={k === 'id' && !!item.id} />}</Form.Item>)}</Form>
    <Failed error={error} /></Modal>
}

function Server({ s, domains, user, reload }: { s: any; domains: any[]; user: User; reload: () => void }) {
  const ask = useAsk(), toast = useToast()
  const [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const sec = may(user, 'admission'), edit = may(user, 'servers')
  const act = async (f: () => Promise<unknown>, msg: string) => { setBusy(true); setError(''); try { await f(); toast(msg); reload() } catch (e) { setError((e as Error).message) } finally { setBusy(false) } }
  const patch = (t: any, body: any) => api(`/api/servers/${s.id}/tools/${encodeURIComponent(t.name)}`, 'PATCH', body)
  const review = (t: any) => ask({
    title: `审核通过 ${t.name}`, action: '审核通过', done: `${t.name} 已通过审核`,
    impact: <>{t.findings?.length > 0 && <p className="danger">描述里发现可疑内容：{t.findings.join('、')}。确认是正常升级再通过。</p>}<p>通过后，登记的指纹更新为当前描述，Agent 可以按授权调用它。</p></>,
    run: async reason => { await patch(t, { status: 'approved', fingerprint: (t.candidate ?? t).fingerprint, reason }); reload() },
  })
  return <Card><Title extra={<Space wrap>
    {edit && <Button icon={<IconSync />} loading={busy} onClick={() => act(() => api(`/api/servers/${s.id}/discover`, 'POST'), '工具清单已更新')}>读取工具清单</Button>}
    {sec && s.status !== 'approved' && <Button type="primary" onClick={() => ask({ title: `审核通过 ${s.id}`, action: '审核通过', done: `${s.id} 已通过审核`, impact: <p>通过后，Agent 可以经网关连接这个服务。每个工具仍要单独审核和授权。</p>, run: async reason => { await api(`/api/servers/${s.id}/approve`, 'POST', { reason }); reload() } })}>审核通过</Button>}
    {sec && s.status !== 'blocked' && <Button status="danger" onClick={() => ask({ title: `封禁 ${s.id}`, action: '封禁', danger: true, done: `${s.id} 已封禁`, impact: <p>所有 Agent 对 {s.name} 的调用会立即被拒绝，不受观察模式影响。</p>, run: async reason => { await api(`/api/servers/${s.id}/block`, 'POST', { reason }); reload() } })}>封禁</Button>}</Space>}>{s.name} <Typography.Text type="secondary" className="mono">{s.id}</Typography.Text></Title>
    <Facts cols={3} rows={[['状态', <Status v={s.status} />], ['负责人', s.owner || <span className="caution">没有负责人</span>], ['提供方', s.external ? '第三方' : '内部'], ['资源域', domains.find(x => x.id === s.domain_id)?.name ?? '没有归属'], ['返回内容', s.untrusted_content || s.external ? '检查间接注入和敏感信息' : '只检查敏感信息'], ['数据级别', s.data_level || '未填'], ['接入档位', TIER[s.token_tier ?? 'annotated']], ['凭据', s.token_tier === 'exchange' ? '每次调用换一个短期子令牌' : s.credential_ref ? <span className="mono">{s.credential_ref}</span> : '没有登记'], ['服务地址', <span className="mono">{s.upstream_url}</span>]]} />
    <div style={{ height: 16 }} /><Failed error={error} />
    <Table rowKey="name" data={s.tools} pagination={false} scroll={{ x: 900 }} noDataElement={edit ? '还没有工具。点“读取工具清单”从服务取回。' : '还没有读取工具清单。'} columns={[
      { title: '工具', render: (_, t: any) => <><strong className="mono">{t.name}</strong>{t.candidate ? <div className="diff"><p>原描述：<del>{t.description || '（无描述）'}</del></p><p>现描述：<ins>{t.candidate.description || '（无描述）'}</ins></p></div> : <div className="muted">{t.description}</div>}
        {t.findings?.length > 0 && <p className="danger">可疑：{t.findings.join('、')}</p>}{t.duplicate_of && <p className="caution">与 {t.duplicate_of} 的工具同名，可能是冒充</p>}</> },
      { title: '状态', width: 160, render: (_, t: any) => <><Status v={t.status} />{t.candidate && <div className="caution">描述已变，调用已暂停</div>}</> },
      { title: '风险标记', width: 200, render: (_, t: any) => sec ? <Space direction="vertical" size={4}><Checkbox checked={t.high_risk} onChange={v => act(() => patch(t, { high_risk: v }), '已更新')}>高风险</Checkbox><Checkbox checked={t.outbound} onChange={v => act(() => patch(t, { outbound: v }), '已更新')}>对外发送{t.outbound && `（${DEST[t.destination] ?? t.destination}）`}</Checkbox></Space>
        : [t.high_risk && '高风险', t.outbound && `对外发送（${DEST[t.destination] ?? t.destination}）`].filter(Boolean).join('、') || <span className="muted">无</span> },
      { title: '检测不可用时', width: 150, render: (_, t: any) => sec ? <Select size="small" aria-label={`${t.name} 检测不可用时`} value={t.on_failure} onChange={v => act(() => patch(t, { on_failure: v }), '已更新')} options={options(FAILURE)} /> : (FAILURE as any)[t.on_failure] },
      ...(sec ? [{ title: '操作', width: 150, render: (_: any, t: any) => <>{(t.status !== 'approved' || t.candidate) && <Button type="text" size="small" onClick={() => review(t)}>审核</Button>}
        {t.status !== 'blocked' && <Button type="text" size="small" status="danger" onClick={() => ask({ title: `封禁 ${t.name}`, action: '封禁', danger: true, done: `${t.name} 已封禁`, impact: <p>所有 Agent 都不能再调用这个工具，不受观察模式影响。</p>, run: async reason => { await patch(t, { status: 'blocked', reason }); reload() } })}>封禁</Button>}</> }] : [])]} /></Card>
}

/** 已有流量的应用改了地址，或放宽了检查，要安全管理员确认。 */
function Held({ app, user, onClose, onDone }: { app: any; user: User; onClose: () => void; onDone: () => void }) {
  const [note, setNote] = useState(''), [error, setError] = useState(''), toast = useToast(), w = app.waiting
  const decide = async (approve: boolean) => { setError(''); try { await api(`/api/apps/${app.id}/review`, 'POST', { approve, comment: note }); toast(approve ? '已确认，几秒内在网关生效' : '已驳回，继续用原来的设置'); onDone(); onClose() } catch (e) { setError((e as Error).message) } }
  const now: Record<string, string> = { 模型地址: app.upstream_base_url || '没有', 检测出故障时: (FAILURE as any)[app.on_failure], 员工令牌: app.require_user_token ? '要求' : '不要求', 来源网段: app.allowed_sources?.join('、') || '不限' }
  return <Modal visible title={`${app.id} ${app.name} 的改动`} onCancel={onClose} style={{ width: 640, maxWidth: '94vw' }} footer={w.by === user.id ? <Button onClick={onClose}>关闭</Button> : <><Button status="danger" onClick={() => decide(false)}>驳回</Button><Button type="primary" onClick={() => decide(true)}>确认</Button></>}><div className="stack">
    <p>{w.by_name} 提出，<Time v={w.at} />。确认前按原来的设置运行。</p>
    <div className="diff">{w.changes.map(([k, v]: string[]) => <div key={k}><p>{k}</p><p>现在：<del>{now[k]}</del></p><p>改成：<ins>{v}</ins></p></div>)}</div>
    {w.changes.some((x: string[]) => x[0] === '模型地址') && <Alert type="warning" content="换了地址，员工的提问会发到新地址。先确认它属于谁。" />}
    {w.by === user.id ? <Alert type="info" content="这是你提出的改动，要另一位安全管理员确认。" /> : <Input.TextArea aria-label="说明" placeholder="说明（驳回时必填）" value={note} onChange={setNote} maxLength={500} />}<Failed error={error} /></div></Modal>
}

const SEARCH: Record<string, SearchField[]> = {
  apps: [['id|name', '应用'], ['owner', '负责人'], ['template', '类型', TEMPLATE]],
  agents: [['id|name', 'Agent'], ['owner', '负责人'], ['status', '状态', { active: '正常', suspended: '已冻结', retired: '已下线' }]],
}

export const Assets = (p: { user: User; arg: string }) => p.arg.split('/')[0] === 'identity' ? <Identity user={p.user} arg={p.arg.slice(9)} /> : <List {...p} />

function List({ user, arg }: { user: User; arg: string }) {
  const tab = LABEL[arg] ? arg : 'apps'
  const { data: d, error, reload } = useData('/api/assets', 10000)
  const [edit, setEdit] = useState<{ kind: string; item: any } | null>(null), [key, setKey] = useState<{ id: string; key: string } | null>(null), [problem, setProblem] = useState(''), [held, setHeld] = useState<any>(null), [q, setQ] = useState<any>({})
  const ask = useAsk()
  const sys = may(user, 'assets'), sec = may(user, 'admission')
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const owner = { title: '负责人', dataIndex: 'owner', render: (v: string) => v || <span className="caution">没有负责人</span> }
  const place = { title: '资源域', dataIndex: 'domain_id', render: (v: string) => d.domains.find((x: any) => x.id === v)?.name ?? (v || <span className="muted">没有归属</span>) }
  const columns: Record<string, any[]> = {
    apps: [{ title: '应用', render: (_: any, a: any) => <><strong>{a.id}</strong> {a.name}{a.waiting && <div className="caution">{a.waiting.changes.map((x: string[]) => x[0]).join('、')}的改动等安全管理员确认</div>}</> }, { title: '类型', dataIndex: 'template', render: (v: string) => (TEMPLATE as any)[v] }, owner, place, { title: '数据级别', dataIndex: 'data_level' }, { title: '模型', dataIndex: 'model' }, { title: '输出去向', dataIndex: 'destination', render: (v: string) => DEST[v] }, { title: '网关 key', dataIndex: 'has_key', render: (v: boolean) => <Badge status={v ? 'success' : 'default'} text={v ? '已生成' : '未生成'} /> },
      ...(sec ? [{ title: '操作', width: 120, render: (_: any, a: any) => a.waiting && <Button type="text" size="small" onClick={() => setHeld(a)}>查看改动</Button> }] : []),
      ...(sys ? [{ title: '操作', width: 200, render: (_: any, a: any) => <><Button type="text" size="small" onClick={() => setEdit({ kind: 'apps', item: { ...a, ...a.waiting?.values } })}>编辑</Button><Button type="text" size="small" onClick={() => ask({ title: `给 ${a.id} 生成网关 key`, action: '生成', done: '已生成新 key', needReason: false, impact: <p>{a.has_key ? '旧 key 会立即失效，应用要换上新 key 才能继续调用。' : '应用用这个 key 访问 AI 网关。'}key 只显示一次。</p>, run: async () => { setKey({ id: a.id, key: (await api(`/api/apps/${a.id}/key`, 'POST')).key }); reload() } })}>生成 key</Button></> }] : [])],
    agents: [{ title: 'Agent', render: (_: any, a: any) => <><strong>{a.id}</strong> {a.name}</> }, { title: '所属应用', dataIndex: 'app_id' }, owner, { title: '用途', dataIndex: 'purpose' }, { title: '可用服务', dataIndex: 'allowed_servers', render: (v: string[]) => v.length ? <span className="mono">{v.join('、')}</span> : <span className="muted">不限</span> }, { title: '状态', dataIndex: 'status', render: (v: string) => <Status v={v} /> },
      ...(sys || sec ? [{ title: '操作', width: 140, render: (_: any, a: any) => <>{sys && <Button type="text" size="small" onClick={() => setEdit({ kind: 'agents', item: a })}>编辑</Button>}
        {sec && (a.status === 'active' ? <Button type="text" size="small" status="danger" onClick={() => ask({ title: `冻结 ${a.id}`, action: '冻结', danger: true, done: `${a.id} 已冻结`, impact: <p>{a.name} 的所有 MCP 调用会立即被拒绝，包括员工通过它发起的任务。</p>, run: async reason => { await api(`/api/agents/${a.id}/suspend`, 'POST', { reason }); reload() } })}>冻结</Button>
          : a.status === 'suspended' && <Button type="text" size="small" onClick={() => ask({ title: `恢复 ${a.id}`, action: '恢复', done: `${a.id} 已恢复`, impact: <p>{a.name} 可以重新按授权调用工具。</p>, run: async reason => { await api(`/api/agents/${a.id}/resume`, 'POST', { reason }); reload() } })}>恢复</Button>)}</> }] : [])],
    discovered: [{ title: '名称', dataIndex: 'name', render: (v: string) => <span className="mono">{v}</span> }, { title: '类型', dataIndex: 'kind', render: (v: string) => v === 'agent' ? 'Agent' : 'MCP 服务' }, { title: '来源', dataIndex: 'source' }, { title: '次数', dataIndex: 'count' }, { title: '最近出现', dataIndex: 'last_ts', render: (v: string) => <Time v={v} /> }, { title: '说明', dataIndex: 'detail' },
      ...(sys ? [{ title: '操作', width: 140, render: (_: any, x: any) => <>{!x.name.startsWith('匿名') && <Button type="text" size="small" onClick={() => setEdit(x.kind === 'agent' ? { kind: 'agents', item: { client_id: x.name } } : { kind: 'servers', item: { name: x.name } })}>登记</Button>}
        <Button type="text" size="small" onClick={() => ask({ title: '标记为误报', action: '标记误报', done: '已标记', impact: <p>{x.name} 不再显示在待登记里，已有的告警和审计不变。</p>, run: async reason => { await api('/api/discovered/ignore', 'POST', { key: x.key, reason }); reload() } })}>误报</Button></> }] : [])],
  }
  const rows = tab === 'discovered' ? d.discovered.filter((x: any) => x.status === 'new') : d[tab].filter((x: any) => match(x, q, SEARCH[tab] ?? []))
  const empty: Record<string, string> = { apps: '没有符合条件的应用。', agents: '没有符合条件的 Agent。', discovered: '没有待登记的资产。有 Agent 调用没登记的服务，或没登记的 Agent 来调用时，会出现在这里。' }
  const bar = <div className="toolbar" style={tab === 'servers' ? { marginBottom: 0 } : undefined}><Space>{may(user, tab === 'servers' ? 'servers' : 'assets') && tab !== 'discovered' && <Button type="primary" icon={<IconPlus />} onClick={() => setEdit({ kind: tab, item: {} })}>新建</Button>}</Space>
    <Button icon={<IconDownload />} onClick={() => download('/api/assets.csv', 'assets.csv').catch(e => setProblem(e.message))}>导出</Button></div>
  return <><Failed error={error || problem} />
    <Card><Title>{LABEL[tab]}</Title>{SEARCH[tab] && <Search fields={SEARCH[tab]} onSearch={setQ} />}{bar}{tab !== 'servers' && <Table rowKey={tab === 'discovered' ? 'key' : 'id'} data={rows} columns={columns[tab]} pagination={pages()} scroll={{ x: 900 }} noDataElement={empty[tab]} />}</Card>
    {tab === 'servers' && (d.servers.length ? d.servers.map((s: any) => <Server key={s.id} s={s} domains={d.domains} user={user} reload={reload} />) : <Card><Empty description="还没有登记 MCP 服务。新建后读取工具清单，再审核。" /></Card>)}
    {held && <Held app={held} user={user} onClose={() => setHeld(null)} onDone={reload} />}
    {edit && <Edit {...edit} domains={d.domains} onClose={() => setEdit(null)} onSaved={reload} />}
    <Modal title={`${key?.id} 的网关 key`} visible={!!key} closable={false} maskClosable={false} escToExit={false} footer={<Button type="primary" onClick={() => setKey(null)}>我已保存</Button>}><Alert type="warning" content="请现在复制并存进凭据系统，关闭后无法再次查看。" /><Typography.Paragraph copyable className="secret mono" style={{ marginTop: 16 }}>{key?.key}</Typography.Paragraph></Modal></>
}
