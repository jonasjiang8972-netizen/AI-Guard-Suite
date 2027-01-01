import { Alert, Badge, Button, Card, DatePicker, Empty, Form, Input, InputNumber, Link, Modal, Select, Skeleton, Space, Spin, Table, Tabs, Tag, Timeline, Typography, Upload } from '@arco-design/web-react'
import { IconCloseCircle, IconDownload, IconExclamationCircle, IconImport, IconLock, IconPlus, IconUser } from '@arco-design/web-react/icon'
import { useState } from 'react'
import { type User, api, download, may, upload, useData } from '../api'
import { Facts, Failed, Panel, Search, type SearchField, Time, Title, match, openRow, options, pages, useAsk, useToast } from '../ui'

const KIND = { api_key: 'API key', pat: '个人访问令牌', service_password: '服务账号密码', refresh_token: 'refresh token', other: '其他' }
const REPLACE = { yes: '能换成短期令牌', no: '不能，只能代管注入', unknown: '还没确认' }
const CRED: Record<string, [string, any]> = { active: ['使用中', 'success'], recycling: ['待回收', 'warning'], recycled: ['已回收', 'default'] }
const VERIFIED: Record<string, string> = { rotated: '系统已核实：换成了新值', gone: '系统已核实：已删除', still: '还是旧值，尚未回收', unknown: '待核实：查不到状态' }
const SECRET: Record<string, string> = { open: '待处理', moved: '已收进凭据产品', rotated: '已轮换，旧值作废', false_positive: '误报' }
const LEAK: Record<string, string> = { 'secret.api_key': 'API key', 'secret.private_key': '私钥', 'secret.token': '令牌', 'secret.password': '口令' }
const AGENT: Record<string, [string, any]> = { active: ['正常', 'success'], suspended: ['已冻结', 'error'], retired: ['已下线', 'default'] }

const Owner = ({ v, state }: { v: string; state: string }) => state === 'missing' ? <Tag size="small" color="red" icon={<IconExclamationCircle />}>没有负责人</Tag> : state === 'left' ? <>{v} <Tag size="small" color="red" icon={<IconCloseCircle />}>已离职</Tag></> : <>{v}</>

/** 吊销、下线前先列出会影响什么（前端 PRD P-07）。 */
function Impact({ kind, id, retire }: { kind: 'user' | 'agent'; id: string; retire?: boolean }) {
  const { data: d, error } = useData(`/api/identity/impact?kind=${kind}&id=${encodeURIComponent(id)}`)
  if (!d) return error ? <Failed error={error} /> : <Spin />
  return <div className="stack"><p>{kind === 'user' ? '此前签发给这名员工的令牌全部作废，他通过任何 Agent 发起的任务都会被拒绝。重新登录后恢复，不影响账号本身。' : retire ? 'Agent 不能再调用任何服务，下线后不能恢复，要用时重新登记。' : '此前签发给这个 Agent 的令牌全部作废，换新令牌后恢复。'}</p>
    <Facts rows={[['近 1 小时的任务', `${d.tasks} 个`], ['等待确认的操作', d.pending ? `${d.pending} 项，会一并取消` : '没有'], ...(d.recent.length ? [['涉及', [...new Set(d.recent.map((r: any) => `${kind === 'user' ? r.agent_id || '未声明的 Agent' : r.user_id || '自主运行'}，${r.server || '模型'}`))].join('；')]] : []) as any,
      ...(retire ? [['名下的凭据', d.credentials.length ? <>{d.credentials.map((c: any) => <div key={c.id}>{c.name}，<span className="mono">{c.ref}</span></div>)}<div className="caution">下线后停用，并进入待回收</div></> : '没有专用凭据']] : []) as any]} /></div>
}

function Agents({ d, user, reload }: { d: any; user: User; reload: () => void }) {
  const FIELDS: SearchField[] = [['id|name', 'Agent'], ['owner', '负责人'], ['status', '状态', { active: '正常', suspended: '已冻结', retired: '已下线' }], ['flag', '问题', { owner: '没有有效负责人', orphan: '孤儿身份' }]]
  const [q, setQ] = useState<any>({}), [sel, setSel] = useState(''), [importing, setImporting] = useState(false)
  const ask = useAsk(), sec = may(user, 'revoke'), edit = may(user, 'identity')
  const rows = d.agents.map((a: any) => ({ ...a, flag: a.orphan ? 'orphan' : a.owner_state !== 'ok' && a.status !== 'retired' ? 'owner' : '' })).filter((a: any) => match(a, q, FIELDS)), a = d.agents.find((x: any) => x.id === sel)
  const revoke = (x: any) => ask({ title: `吊销 ${x.id} 的令牌`, action: '吊销', danger: true, done: '已吊销，几秒内在网关生效', impact: <Impact kind="agent" id={x.id} />, run: async reason => { await api('/api/identity/revoke', 'POST', { kind: 'agent', id: x.id, reason }); reload() } })
  const retire = (x: any) => ask({ title: `下线 ${x.id}`, action: '下线', danger: true, done: `${x.id} 已下线`, impact: <Impact kind="agent" id={x.id} retire />, run: async reason => { await api(`/api/agents/${x.id}/retire`, 'POST', { reason }); reload() } })
  const register = (x: any, s: string) => ask({ title: `登记来源 ${s}`, action: '登记', needReason: false, done: '已登记', impact: <p>登记后，{x.id} 的令牌只允许从已登记的来源使用，从别处使用会告警。{x.allowed_sources?.length ? `现在已登记 ${x.allowed_sources.join('、')}。` : '这是第一条，登记后其他来源都会告警。'}</p>, run: async () => { await api(`/api/agents/${x.id}`, 'PUT', { allowed_sources: [...(x.allowed_sources ?? []), s] }); reload() } })
  return <><Search fields={FIELDS} onSearch={setQ} /><div className="toolbar"><span>{edit && <Button icon={<IconImport />} onClick={() => setImporting(true)}>导入身份清单</Button>}</span></div>
    <Table rowKey="id" data={rows} pagination={pages()} scroll={{ x: 980 }} noDataElement="没有符合条件的身份。" onRow={openRow(x => setSel(x.id))} columns={[{ title: 'Agent', render: (_, x: any) => <><strong>{x.id}</strong> {x.name}</> }, { title: '负责人', render: (_, x: any) => <Owner v={x.owner} state={x.owner_state} /> }, { title: '所属应用', dataIndex: 'app_id', width: 90 }, { title: '用途', dataIndex: 'purpose' },
      { title: '最近使用', width: 150, render: (_, x: any) => <>{x.last_ts ? <Time v={x.last_ts} /> : <span className="muted">从没用过</span>}{x.orphan && <div><Tag size="small" color="orange" icon={<IconExclamationCircle />}>孤儿身份</Tag></div>}</> }, { title: '调用次数', dataIndex: 'calls', width: 90 }, { title: '状态', width: 90, render: (_, x: any) => <Badge status={AGENT[x.status][1]} text={AGENT[x.status][0]} /> },
      ...(sec ? [{ title: '操作', width: 160, render: (_: any, x: any) => x.status !== 'retired' && <><Button type="text" size="small" status="danger" onClick={() => revoke(x)}>吊销</Button><Button type="text" size="small" status="danger" onClick={() => retire(x)}>下线</Button></> }] : [])]} />
    <Panel title={a?.name} open={!!a} onClose={() => setSel('')}>{a && <div className="stack"><p className="mono muted">{a.id}</p>{a.orphan && <Alert type="warning" content={`连续 ${d.orphan_days} 天没有调用。确认不用了就下线。`} />}
      <Facts rows={[['状态', <Badge status={AGENT[a.status][1]} text={AGENT[a.status][0]} />], ['负责人', <Owner v={a.owner} state={a.owner_state} />], ['客户端身份', <span className="mono">{a.client_id}</span>], ['用途', a.purpose || '没填'], ['数据级别', a.data_level || '没填'], ['可用服务', a.allowed_servers.join('、') || '不限'], ['专用凭据', Object.entries(a.credentials ?? {}).length ? Object.entries(a.credentials).map(([s, r]) => <div key={s}>{s}：<span className="mono">{String(r)}</span></div>) : '没有，用服务上登记的'], ['上次吊销', a.revoked_at ? <Time v={a.revoked_at} /> : '没有']]} />
      <div><Typography.Title heading={6}>使用来源</Typography.Title><Table rowKey="source" size="small" data={a.sources} pagination={pages(10, true)} noDataElement="还没有使用记录。" columns={[{ title: '来源', dataIndex: 'source', render: v => <span className="mono">{v}</span> }, { title: '次数', dataIndex: 'calls' }, { title: '最近', dataIndex: 'last_ts', render: v => <Time v={v} /> }, ...(may(user, 'assets') ? [{ title: '操作', render: (_: any, s: any) => <Button type="text" size="small" onClick={() => register(a, s.source)}>登记这个来源</Button> }] : [])]} />
        <p className="muted" style={{ marginTop: 8 }}>{a.allowed_sources?.length ? `只允许从 ${a.allowed_sources.join('、')} 使用，从别处使用会告警。` : '没有登记来源，不检查令牌从哪里使用。'}</p></div></div>}</Panel>
    {importing && <ImportIdentities onClose={() => setImporting(false)} />}</>
}

function ImportIdentities({ onClose }: { onClose: () => void }) {
  const [source, setSource] = useState('idp'), [error, setError] = useState(''), [done, setDone] = useState<any>(null), [busy, setBusy] = useState(false)
  async function pick(f: File) { setBusy(true); setError(''); try { setDone(await upload(`/api/identity/import/${source}`, await f.text())) } catch (e) { setError((e as Error).message) } finally { setBusy(false) } }
  return <Modal visible title="导入身份清单" onCancel={onClose} footer={<Button onClick={onClose}>关闭</Button>}><div className="stack">
    <p>从身份平台或云平台导出清单，在这里导入。没登记过的身份会放进“待登记”，逐个补上负责人和用途。</p>
    <Form layout="vertical"><Form.Item label="来源"><Select value={source} onChange={setSource} options={[{ value: 'idp', label: '身份平台（OAuth 客户端和服务账号）' }, { value: 'cloud', label: '云平台（IAM 角色）' }]} /></Form.Item></Form>
    <p className="muted">认得 Keycloak 客户端、Entra ID 应用、AWS IAM 角色的 JSON 导出，也可以用带表头 id,name,owner 的 CSV。</p>
    <Upload autoUpload={false} showUploadList={false} accept=".json,.csv,.txt" onChange={(_, f) => { if (f.originFile) pick(f.originFile) }}><Button type="primary" loading={busy} icon={<IconImport />}>选择文件</Button></Upload>
    {done && <Alert type="success" content={<>共 {done.total} 个身份，新发现 {done.new} 个。{done.new > 0 && <Link href="#/assets/discovered">去登记</Link>}</>} />}<Failed error={error} /></div></Modal>
}

function EditCredential({ item, onClose, onSaved }: { item: any; onClose: () => void; onSaved: () => void }) {
  const [form] = Form.useForm(), [error, setError] = useState(''), toast = useToast()
  async function save() {
    let v: any
    try { v = await form.validate() } catch { return }
    const { ref, ...rest } = v
    try { item.id ? await api(`/api/credentials/${item.id}`, 'PUT', { ...rest, expires_at: v.expires_at ?? '' }) : await api('/api/credentials', 'POST', { ...rest, ref: ref.trim(), expires_at: v.expires_at ?? '' }); toast('已保存'); onSaved(); onClose() } catch (e) { setError((e as Error).message) }
  }
  return <Modal visible title={item.id ? '编辑登记信息' : '登记长期凭据'} okText="保存" onOk={save} onCancel={onClose} style={{ width: 680, maxWidth: '94vw' }}><Alert type="info" style={{ marginBottom: 16 }} content="这里只登记引用，不填凭据的值。值留在凭据产品里，网关调用时现取。" />
    <Form form={form} layout="vertical" className="two" initialValues={{ kind: 'other', replaceable: 'unknown', rotate_days: 90, ...item, expires_at: item.expires_at?.slice(0, 10) }}>
      {!item.id && <Form.Item className="wide" label="凭据引用" field="ref" rules={[{ required: true, message: '请填写凭据引用' }]}><Input placeholder="vault:连接器/路径#字段，或 env:变量名" /></Form.Item>}
      <Form.Item label="名称" field="name" rules={[{ required: true, message: '请填写名称' }]}><Input maxLength={160} /></Form.Item><Form.Item label="负责人" field="owner" rules={[{ required: true, message: '请填写负责人' }]}><Input maxLength={128} /></Form.Item>
      <Form.Item label="类型" field="kind"><Select options={options(KIND)} /></Form.Item><Form.Item label="能不能换成短期令牌" field="replaceable"><Select options={options(REPLACE)} /></Form.Item>
      <Form.Item label="到期日" field="expires_at"><DatePicker style={{ width: '100%' }} /></Form.Item><Form.Item label="每隔多少天轮换" field="rotate_days"><InputNumber min={1} max={3650} suffix="天" /></Form.Item></Form><Failed error={error} /></Modal>
}

function Credentials({ d, user, reload }: { d: any; user: User; reload: () => void }) {
  const FIELDS: SearchField[] = [['name|ref', '凭据'], ['owner', '负责人'], ['status', '状态', { active: '使用中', recycling: '待回收', recycled: '已回收' }], ['due', '期限', { expired: '已到期', expiring: '快到期', rotate: '该轮换了' }]]
  const [q, setQ] = useState<any>({}), [sel, setSel] = useState(''), [edit, setEdit] = useState<any>(null), [busy, setBusy] = useState(false), [error, setError] = useState('')
  const ask = useAsk(), toast = useToast(), sec = may(user, 'revoke'), admin = may(user, 'identity')
  const x = d.credentials.find((c: any) => c.id === sel), rows = d.credentials.filter((c: any) => match(c, q, FIELDS))
  const check = async () => { setBusy(true); setError(''); try { const r = await api(`/api/credentials/${x.id}/check`, 'POST'); toast(r.verified ? VERIFIED[r.verified] : `核查结果：${r.check_result}`, r.verified ? ['rotated', 'gone'].includes(r.verified) : r.check_result === '正常'); reload() } catch (e) { setError((e as Error).message) } finally { setBusy(false) } }
  const confirm = (reuse: boolean) => ask({ title: reuse ? '旧值已回收，新值继续使用' : '确认已回收', action: '确认', needReason: !['rotated', 'gone'].includes(x.verified), done: '已确认，写入状态日志',
    impact: <p>{reuse ? '同一个引用里已经是新值，确认后网关恢复取用。' : '确认后这条引用不再使用。'}{!['rotated', 'gone'].includes(x.verified) && <span className="caution"> 系统没能核实旧值已经作废，请说明你是怎么确认的。</span>}</p>, run: async note => { await api(`/api/credentials/${x.id}/confirm`, 'POST', { reuse, note }); reload() } })
  const Used = ({ v }: { v: any[] }) => v.length ? <>{v.map((u, i) => <div key={i}>{{ server: 'MCP 服务', app: '应用', agent: 'Agent', channel: '通知通道' }[u.kind as 'app']} {u.id}</div>)}</> : <span className="muted">没有地方在用</span>
  const State = ({ c }: { c: any }) => <><Badge status={CRED[c.status][1]} text={CRED[c.status][0]} />{c.status === 'recycling' && <div className={c.verified === 'still' ? 'danger' : 'muted'}>{VERIFIED[c.verified] ?? '等待核查'}</div>}</>
  const Due = ({ c }: { c: any }) => c.due ? <Tag size="small" color={c.due === 'expired' ? 'red' : 'orange'} icon={<IconExclamationCircle />}>{c.due_text}</Tag> : c.expires_at ? <>{c.expires_at.slice(0, 10)} 到期</> : <span className="muted">没有到期日</span>
  return <><Search fields={FIELDS} onSearch={setQ} /><div className="toolbar"><span>{admin && <Button type="primary" icon={<IconPlus />} onClick={() => setEdit({})}>登记</Button>}</span><Button icon={<IconDownload />} onClick={() => download('/api/credentials.csv', 'credentials.csv').catch(e => setError(e.message))}>导出</Button></div><Failed error={error} />
    <Table rowKey="id" data={rows} pagination={pages()} scroll={{ x: 980 }} noDataElement="还没有登记凭据。在应用、Agent 或 MCP 服务上填了凭据引用，会自动出现在这里。" onRow={openRow(c => setSel(c.id))} columns={[{ title: '凭据', render: (_, c: any) => <><strong>{c.name}</strong><div className="mono muted">{c.ref}</div>{c.leaked > 0 && <Tag size="small" color="red" icon={<IconExclamationCircle />}>在 {c.leaked} 处以明文出现</Tag>}</> }, { title: '类型', dataIndex: 'kind', width: 120, render: v => (KIND as any)[v] }, { title: '负责人', width: 160, render: (_, c: any) => <Owner v={c.owner} state={c.owner_state} /> },
      { title: '存放', width: 110, render: (_, c: any) => c.in_vault ? '凭据产品' : <span className="caution">环境变量</span> }, { title: '用在哪', width: 170, render: (_, c: any) => <Used v={c.used_by} /> }, { title: '期限', width: 180, render: (_, c: any) => <Due c={c} /> }, { title: '状态', width: 170, render: (_, c: any) => <State c={c} /> }]} />
    <Panel title={x?.name} open={!!x} onClose={() => setSel('')}>{x && <div className="stack">
      {x.leaked > 0 && <Alert type="error" content={`这个值在 ${x.leaked} 处代码或配置里以明文出现，应当停用并轮换。`} />}{x.status === 'recycling' && <Alert type="warning" title="已停用，等待回收" content={<>网关不再取用这条凭据。请在凭据产品里轮换或删除旧值，再回来核查、确认。{x.verified && <p>{VERIFIED[x.verified]}，核查于 <Time v={x.checked_at} />。</p>}</>} />}
      {admin && x.status !== 'recycled' && <Space wrap>{x.status === 'recycling' && sec && <>{x.verified === 'rotated' && <Button type="primary" onClick={() => confirm(true)}>旧值已回收，继续用新值</Button>}<Button type={x.verified === 'rotated' ? 'secondary' : 'primary'} onClick={() => confirm(false)}>确认已回收</Button></>}
        <Button loading={busy} onClick={check}>立即核查</Button><Button onClick={() => setEdit(x)}>编辑</Button>{sec && user.modules.recycle && x.status === 'active' && <Button status="danger" onClick={() => ask({ title: `停用 ${x.name}`, action: '停用', danger: true, done: '已停用，几秒内在网关生效', impact: <><p>网关立即不再取用这条凭据。下面这些地方的调用会失败，直到换成新值并确认：</p><Used v={x.used_by} /></>, run: async reason => { await api(`/api/credentials/${x.id}/recycle`, 'POST', { reason }); reload() } })}>停用并回收</Button>}</Space>}<Failed error={error} />
      <Facts rows={[['引用', <span className="mono">{x.ref}</span>], ['状态', <State c={x} />], ['类型', (KIND as any)[x.kind]], ['负责人', <Owner v={x.owner} state={x.owner_state} />], ['能不能换成短期令牌', (REPLACE as any)[x.replaceable]], ['用在哪', <Used v={x.used_by} />], ['期限', <Due c={x} />], ['轮换周期', x.rotate_days ? `${x.rotate_days} 天` : '没有设'], ['上次轮换', x.rotated_at ? <Time v={x.rotated_at} /> : '不知道'], ['指纹', x.fingerprint ? <span className="mono">{x.fingerprint}</span> : '还没有核查过'], ['最近核查', x.checked_at ? <><Time v={x.checked_at} />，{x.check_result}</> : '没有']]} />
      <div><Typography.Title heading={6}>状态日志</Typography.Title><Timeline>{(x.log ?? []).map((l: any, i: number) => <Timeline.Item key={i}><p>{l.text}</p><p className="muted">{l.actor}，<Time v={l.ts} /></p></Timeline.Item>)}</Timeline></div></div>}</Panel>
    {edit && <EditCredential item={edit} onClose={() => setEdit(null)} onSaved={reload} />}</>
}

function Secrets({ d, user, reload }: { d: any; user: User; reload: () => void }) {
  const FIELDS: SearchField[] = [['source|path', '位置'], ['owner', '负责人'], ['category', '类型', LEAK], ['status', '处置', SECRET]]
  const [q, setQ] = useState<any>({}), [help, setHelp] = useState(''), [item, setItem] = useState<any>(null), [error, setError] = useState(''), [done, setDone] = useState<any>(null)
  const [form] = Form.useForm(), toast = useToast(), admin = may(user, 'identity')
  async function pick(f: File) { setError(''); setDone(null); try { let body; try { body = JSON.parse(await f.text()) } catch { throw new Error('文件不是合法的 JSON，请选择扫描工具生成的报告') } setDone(await api('/api/secrets/import', 'POST', body)); reload() } catch (e) { setError((e as Error).message) } }
  async function save() { let v: any; try { v = await form.validate() } catch { return } try { await api(`/api/secrets/${item.id}`, 'PATCH', v); toast('已保存'); setItem(null); reload() } catch (e) { setError((e as Error).message) } }
  return <><Search fields={FIELDS} onSearch={setQ} /><div className="toolbar">{admin ? <Space><Upload autoUpload={false} showUploadList={false} accept=".json" onChange={(_, f) => { if (f.originFile) pick(f.originFile) }}><Button type="primary" icon={<IconImport />}>导入扫描报告</Button></Upload><Button onClick={async () => { try { setHelp((await api('/api/secrets/scan-key')).key) } catch (e) { setError((e as Error).message) } }}>怎么扫描</Button></Space> : <span />}</div>
    {done && <Alert closable type="success" style={{ marginBottom: 16 }} content={`导入 ${done.secrets} 处，新增 ${done.new} 处；新发现 ${done.mcp_servers} 个 MCP 服务。`} />}{!item && <Failed error={error} />}
    <Table rowKey="id" data={d.secrets.filter((s: any) => match(s, q, FIELDS))} pagination={pages()} scroll={{ x: 980 }} noDataElement={admin ? '没有记录。点“怎么扫描”，在代码仓库里跑一次扫描，再导入报告。' : '没有记录。'} columns={[{ title: '位置', render: (_, s: any) => <><strong>{s.source}</strong><div className="mono muted">{s.path}:{s.line}</div></> }, { title: '类型', dataIndex: 'category', width: 90, render: v => LEAK[v] ?? v }, { title: '指纹', dataIndex: 'fingerprint', width: 180, render: (v, s: any) => <><span className="mono">{v}</span>{s.credential && <div>就是“{s.credential.name}”</div>}</> }, { title: '负责人', dataIndex: 'owner', width: 130, render: v => v || <span className="caution">没有登记</span> },
      { title: '处置', width: 220, render: (_, s: any) => <><Badge status={s.status === 'open' ? 'error' : s.status === 'false_positive' ? 'default' : 'success'} text={SECRET[s.status]} />{s.note && <div className="muted">{s.handled_by}：{s.note}</div>}{!s.present && <div className="muted">最近一次扫描已不在原处</div>}</> }, { title: '最近扫到', dataIndex: 'last_seen', width: 150, render: v => <Time v={v} /> }, ...(admin ? [{ title: '操作', width: 80, render: (_: any, s: any) => <Button type="text" size="small" onClick={() => { setError(''); form.setFieldsValue({ owner: s.owner, status: s.status === 'open' ? undefined : s.status, note: '' }); setItem(s) }}>处置</Button> }] : [])]} />
    <Modal visible={!!item} title="处置明文密钥" okText="保存" onOk={save} onCancel={() => setItem(null)}><p style={{ marginBottom: 16 }} className="mono">{item?.source} {item?.path}:{item?.line}</p><Alert type="info" style={{ marginBottom: 16 }} content="只从代码里删掉不够，旧值还留在提交历史里。请先在凭据产品里轮换，让旧值作废。" />
      <Form form={form} layout="vertical"><Form.Item label="负责人" field="owner" rules={[{ required: true, message: '请填写负责人' }]}><Input maxLength={128} /></Form.Item><Form.Item label="处置结果" field="status" rules={[{ required: true, message: '请选择处置结果' }]}><Select options={options({ moved: SECRET.moved, rotated: SECRET.rotated, false_positive: SECRET.false_positive })} /></Form.Item><Form.Item label="说明" field="note" rules={[{ required: true, message: '请填写说明' }, { minLength: 2, message: '至少 2 个字' }]}><Input.TextArea maxLength={500} /></Form.Item></Form><Failed error={error} /></Modal>
    <Modal visible={!!help} title="扫描代码和配置" onCancel={() => setHelp('')} footer={<Button type="primary" onClick={() => setHelp('')}>关闭</Button>} style={{ width: 680, maxWidth: '94vw' }}><p>在能访问代码仓库的机器上运行。报告里只有指纹和位置，没有密钥原文；同时会找出 MCP 配置文件里的服务。</p>
      <Typography.Paragraph copyable={{ text: `AIGS_SCAN_KEY=${help} python -m aigs.scan ./仓库目录 --source 仓库名 -o report.json` }} className="secret mono" style={{ margin: '12px 0' }}>AIGS_SCAN_KEY={help} \{'\n'}python -m aigs.scan ./仓库目录 --source 仓库名 -o report.json</Typography.Paragraph><p className="muted">扫描密钥只用来算指纹，让同一个密钥在不同仓库里能对上。只扫当前文件，不扫提交历史。</p></Modal></>
}

function Users({ d, user, reload }: { d: any; user: User; reload: () => void }) {
  const FIELDS: SearchField[] = [['name|user_id', '员工'], ['directory', '账号', { active: '在职', disabled: '已禁用' }]]
  const [q, setQ] = useState<any>({}), [id, setId] = useState('')
  const ask = useAsk(), sec = may(user, 'revoke')
  const revoke = (uid: string, name: string) => ask({ title: `吊销 ${name} 的授权`, action: '吊销', danger: true, done: '已吊销，几秒内在网关生效', impact: <Impact kind="user" id={uid} />, run: async reason => { await api('/api/identity/revoke', 'POST', { kind: 'user', id: uid, reason }); setId(''); reload() } })
  return <><Alert type={d.scim ? 'info' : 'warning'} style={{ marginBottom: 16 }} content={d.scim ? `身份系统通过 SCIM 推送员工状态，目录里有 ${d.directory} 人。账号被禁用后，几秒内收回他的全部委托。` : '没有开启 SCIM，平台不知道员工是否离职。离职后要在这里手动吊销，或等他的令牌过期。'} />
    <Search fields={FIELDS} onSearch={setQ} />{sec && <div className="toolbar"><Space><Input placeholder="按员工编号吊销" value={id} onChange={setId} style={{ width: 220 }} /><Button status="danger" disabled={!id.trim()} onClick={() => revoke(id.trim(), id.trim())}>吊销</Button></Space></div>}
    <Table rowKey="user_id" data={d.users.filter((u: any) => match(u, q, FIELDS))} pagination={pages()} scroll={{ x: 820 }} noDataElement="近 7 天没有员工通过 Agent 发起任务。" columns={[{ title: '员工', render: (_, u: any) => <><strong>{u.name}</strong><div className="mono muted">{u.user_id}</div></> }, { title: '账号', width: 110, render: (_, u: any) => u.directory ? <Badge status={u.directory === 'active' ? 'success' : 'error'} text={u.directory === 'active' ? '在职' : '已禁用'} /> : <span className="muted">不在目录里</span> }, { title: '通过哪些 Agent', render: (_, u: any) => u.agents.join('、') }, { title: '近 7 天工具调用', dataIndex: 'calls', width: 140 }, { title: '最近', dataIndex: 'last_ts', width: 150, render: v => <Time v={v} /> }, { title: '上次吊销', width: 150, render: (_, u: any) => u.revoked_at ? <Time v={u.revoked_at} /> : <span className="muted">没有</span> },
      ...(sec ? [{ title: '操作', width: 80, render: (_: any, u: any) => <Button type="text" size="small" status="danger" onClick={() => revoke(u.user_id, u.name)}>吊销</Button> }] : [])]} /></>
}

function Vaults({ d, user, reload }: { d: any; user: User; reload: () => void }) {
  const [edit, setEdit] = useState<any>(null), [error, setError] = useState(''), [busy, setBusy] = useState(''), [more, setMore] = useState(false)
  const [form] = Form.useForm(), toast = useToast(), ask = useAsk(), sec = may(user, 'revoke')
  const auth = Form.useWatch('auth', form) ?? edit?.auth ?? 'approle'
  const env = d.credentials.filter((c: any) => !c.in_vault && c.status !== 'recycled').length
  async function save() { let v: any; try { v = await form.validate() } catch { return } try { const { id, ...body } = v; await api(`/api/connectors/${edit.id ?? id.trim()}`, 'PUT', { ...edit, ...body }); toast('已保存'); setEdit(null); reload() } catch (e) { setError((e as Error).message) } }
  const test = async (id: string) => { setBusy(id); setError(''); try { const r = await api(`/api/connectors/${id}/test`, 'POST'); toast(r.detail, r.ok) } catch (e) { setError((e as Error).message) } finally { setBusy('') } }
  return <>{!d.connectors.length && <Alert type="warning" style={{ marginBottom: 16 }} content="还没有对接凭据产品。现在凭据只能放在环境变量里：密钥会留在主机上，轮换后要重启服务。" />}{d.connectors.length > 0 && env > 0 && <Alert type="info" style={{ marginBottom: 16 }} content={`还有 ${env} 条凭据放在环境变量里，建议迁到凭据产品。`} />}
    <div className="toolbar"><span>{sec && <Button type="primary" icon={<IconPlus />} onClick={() => { setError(''); setMore(false); setEdit({}) }}>添加</Button>}</span></div>{!edit && <Failed error={error} />}
    <Table rowKey="id" data={d.connectors} pagination={false} scroll={{ x: 760 }} noDataElement={<Empty description="没有凭据产品" />} columns={[{ title: '名称', render: (_, c: any) => <><strong>{c.name || c.id}</strong><div className="mono muted">vault:{c.id}/…</div></> }, { title: '产品', render: () => 'Vault / OpenBao' }, { title: '地址', dataIndex: 'address', render: v => <span className="mono">{v}</span> }, { title: '认证方式', dataIndex: 'auth', render: v => v === 'approle' ? 'AppRole' : '固定令牌' }, { title: '路径前缀', render: (_, c: any) => <span className="mono">{[c.mount, c.prefix].filter(Boolean).join('/')}</span> },
      ...(may(user, 'identity') ? [{ title: '操作', width: 210, render: (_: any, c: any) => <><Button type="text" size="small" loading={busy === c.id} onClick={() => test(c.id)}>测试连接</Button>{sec && <><Button type="text" size="small" onClick={() => { setError(''); setMore(false); setEdit(c) }}>编辑</Button><Button type="text" size="small" status="danger" onClick={() => ask({ title: `删除 ${c.name || c.id}`, action: '删除', danger: true, needReason: false, done: '已删除', impact: <p>还有凭据在用时不能删除。</p>, run: async () => { await api(`/api/connectors/${c.id}`, 'DELETE'); reload() } })}>删除</Button></>}</> }] : [])]} />
    {edit && <Modal visible title={edit.id ? `编辑 ${edit.id}` : '添加凭据产品'} okText="保存" onOk={save} onCancel={() => setEdit(null)} style={{ width: 680, maxWidth: '94vw' }}>
      <Form form={form} layout="vertical" className="two" initialValues={{ auth: 'approle', role_id_env: 'AIGS_VAULT_ROLE_ID', secret_id_env: 'AIGS_VAULT_SECRET_ID', token_env: 'AIGS_VAULT_TOKEN', mount: 'secret', timeout_ms: 2000, cache_seconds: 0, ...edit }}>
        {!edit.id && <Form.Item label="编号" field="id" rules={[{ required: true, message: '请填写编号' }, { match: /^[a-z0-9][a-z0-9_-]{0,31}$/, message: '用小写字母、数字、横线和下划线' }]}><Input placeholder="如 corp-vault，写在凭据引用里" /></Form.Item>}<Form.Item label="名称" field="name"><Input /></Form.Item>
        <Form.Item label="地址" field="address" rules={[{ required: true, message: '请填写地址' }, { match: /^https?:\/\/\S+$/, message: '以 https:// 开头' }]}><Input placeholder="https://vault.example.com:8200" /></Form.Item><Form.Item label="认证方式" field="auth"><Select options={[{ value: 'approle', label: 'AppRole（推荐）' }, { value: 'token', label: '固定令牌' }]} /></Form.Item><Form.Item label="凭据路径前缀" field="prefix" extra="引用里的路径都从这里往下找"><Input placeholder="如 aigs" /></Form.Item>
        {auth === 'approle' ? <><Form.Item label="Role ID 的环境变量名" field="role_id_env"><Input /></Form.Item><Form.Item label="Secret ID 的环境变量名" field="secret_id_env"><Input /></Form.Item></> : <Form.Item label="令牌的环境变量名" field="token_env"><Input /></Form.Item>}
        <div className="wide"><Link onClick={() => setMore(!more)}>{more ? '收起高级设置' : '高级设置'}</Link></div>
        {more && <><Form.Item label="引擎挂载点" field="mount"><Input /></Form.Item><Form.Item label="命名空间" field="namespace"><Input /></Form.Item><Form.Item label="超时" field="timeout_ms"><InputNumber min={100} max={10000} suffix="毫秒" /></Form.Item><Form.Item label="缓存多久" field="cache_seconds" extra="0 表示每次调用都现取"><InputNumber min={0} max={300} suffix="秒" /></Form.Item></>}</Form>
      <p className="muted">登录凭据产品用的 Role ID、Secret ID 或令牌，在网关和控制面的环境变量里配置，这里只填变量名。</p><Failed error={error} /></Modal>}</>
}

/** 换给后端用的子令牌，用这把密钥签名。 */
function Signing({ d, user, reload }: { d: any; user: User; reload: () => void }) {
  const ask = useAsk(), now = new Date().toISOString(), live = d.signing.filter((k: any) => k.active_at <= now).at(-1)?.kid
  return <div className="stack"><p>网关把员工的令牌换成只给一个后端用的短期子令牌，用下面的密钥签名。几个网关共用一把，每 {d.rotate_days} 天自动换一次：新密钥提前一天公布，后端不用改配置。</p>
    <Table rowKey="kid" data={d.signing} pagination={false} columns={[{ title: '密钥编号', dataIndex: 'kid', render: v => <span className="mono">{v}</span> }, { title: '启用时间', dataIndex: 'active_at', render: v => <Time v={v} /> }, { title: '状态', render: (_, k: any) => <Badge status={k.kid === live ? 'success' : 'default'} text={k.kid === live ? '使用中' : k.active_at > now ? '已公布，还没启用' : '已停用，等待撤下'} /> }]} />
    {may(user, 'revoke') && <div><Button status="danger" onClick={() => ask({ title: '立即更换签名密钥', action: '更换', danger: true, done: '已更换，几秒内在网关生效', impact: <p>怀疑私钥泄露时才用。旧密钥马上作废，正在进行的调用可能失败一次；后端如果缓存了公钥，要等它重新读取。</p>, run: async reason => { await api('/api/identity/signing-key', 'POST', { reason }); reload() } })}>立即更换</Button></div>}</div>
}

export function Identity({ user, arg }: { user: User; arg: string }) {
  const { data: d, error, reload } = useData('/api/identity', 10000)
  const tab = ['agents', 'credentials', 'secrets', 'users', 'vaults', 'signing'].includes(arg) ? arg : 'agents'
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const live = d.agents.filter((a: any) => a.status !== 'retired'), used = d.credentials.filter((c: any) => c.status !== 'recycled')
  const stats: [string, number, string, any][] = [['没有有效负责人的 Agent', live.filter((a: any) => a.owner_state !== 'ok').length, 'agents', <IconUser />], ['孤儿身份', live.filter((a: any) => a.orphan).length, 'agents', <IconExclamationCircle />], ['到期、该轮换或待回收的凭据', used.filter((c: any) => c.due || c.status === 'recycling').length, 'credentials', <IconLock />], ['没处置的明文密钥', d.secrets.filter((s: any) => s.status === 'open').length, 'secrets', <IconCloseCircle />]]
  const P = { agents: Agents, credentials: Credentials, secrets: Secrets, users: Users, vaults: Vaults, signing: Signing }[tab as 'agents']
  return <><Failed error={error} retry={reload} /><Card><div className="stats">{stats.map(([l, n, t, icon]) => <a key={l} href={`#/assets/identity/${t}`}><span className="icon">{icon}</span><div><div className="label">{l}</div><div className="count num">{n}<small>项</small></div></div></a>)}</div></Card>
    <Card><Title>身份与令牌</Title><Tabs activeTab={tab} onChange={k => { location.hash = `#/assets/identity/${k}` }} style={{ marginBottom: 16 }}>{[['agents', '非人身份'], ['credentials', '长期凭据'], ['secrets', '散落密钥'], ['users', '员工授权'], ['vaults', '凭据产品'], ['signing', '签名密钥']].map(([k, l]) => <Tabs.TabPane key={k} title={l} />)}</Tabs><P key={tab} d={d} user={user} reload={reload} /></Card></>
}
