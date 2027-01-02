import { Alert, Button, Card, Checkbox, DatePicker, Form, Input, InputNumber, Link, Select, Skeleton, Space, Switch, Table, Tag } from '@arco-design/web-react'
import { IconPlus } from '@arco-design/web-react/icon'
import { useRef, useState } from 'react'
import { type User, api, may, upload, useData } from '../api'
import { Failed, Reason, Time, Title, pages, useAsk, useToast } from '../ui'
import { Dialog, need } from './Access'

/** 外部方（P-16）：合同范围、来源、限流，终止合作。 */
export function Partners({ user }: { user: User }) {
  const { data: d, error, reload } = useData<any>('/api/partners', 15000), [edit, setEdit] = useState<any>(null), ask = useAsk(), sys = may(user, 'partners'), sec = may(user, 'revoke')
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const end = (p: any) => ask({ title: `和${p.name}终止合作`, action: '终止合作', danger: true, done: '已终止，几秒内生效', impact: <p>它名下 {p.agents.filter((a: any) => a.status !== 'retired').length} 个 Agent 全部下线，令牌作废，专用凭据进入待回收。不能恢复，再合作要重新登记。</p>, run: async reason => { await api(`/api/partners/${p.id}/end`, 'POST', { reason }); reload() } })
  return <Card><Title extra={sys && <Button type="primary" icon={<IconPlus />} onClick={() => setEdit({})}>登记外部方</Button>}>外部方</Title><Failed error={error} retry={reload} />
    <p className="muted" style={{ marginBottom: 16 }}>子公司、合作伙伴、供应链的 Agent 访问我方服务时，只能用合同范围里的工具。传来的内容按不可信处理，返回的内容按对外规则再查一遍。Agent 在<Link href="#/assets/agents">Agent 页</Link>登记时选所属外部方。</p>
    <Table rowKey="id" data={d.items} pagination={pages()} scroll={{ x: 1080 }} noDataElement="还没有登记外部方。" columns={[{ title: '外部方', render: (_, p: any) => <><strong>{p.name}</strong><div className="mono muted">{p.id}</div></> },
      { title: '状态', width: 100, render: (_, p: any) => p.status === 'ended' ? <Tag size="small">已终止</Tag> : p.expired ? <Tag size="small" color="red">合同到期</Tag> : <Tag size="small" color="green">合作中</Tag> }, { title: '合同', render: (_, p: any) => <>{p.contract || <span className="muted">没填编号</span>}<div className="muted">{p.starts_on || '不限'} 至 {p.expires_on || '不限'}</div></> },
      { title: '能用的工具', render: (_, p: any) => p.tools.length ? p.tools.map((t: string) => <div key={t} className="mono">{t}</div>) : <span className="caution">一个都不能用</span> }, { title: '来源和限流', width: 190, render: (_, p: any) => <>{p.allowed_sources.join('、') || '来源不限'}<div className="muted">每分钟 {p.per_minute} 次{p.cert_sha256.length > 0 && '，要验证书'}</div></> },
      { title: '它的 Agent', width: 210, render: (_, p: any) => p.agents.length ? p.agents.map((a: any) => <div key={a.id}><span className="mono">{a.id}</span>{a.status !== 'active' && <span className="muted">（已停）</span>}<div className="muted">近 30 天 {a.calls} 次{a.last_ts && <>，最近 <Time v={a.last_ts} /></>}</div></div>) : <span className="muted">还没有</span> },
      { title: '操作', width: 150, render: (_, p: any) => p.status === 'active' && <Space direction="vertical" size={0}>{sys && <Button type="text" size="small" onClick={() => setEdit(p)}>修改</Button>}{sec && <Button type="text" size="small" status="danger" onClick={() => end(p)}>终止合作</Button>}</Space> }]} />
    {edit && <Dialog title={edit.id ? `修改 ${edit.name}` : '登记外部方'} done="已保存，几秒内生效" onClose={() => setEdit(null)} init={{ per_minute: 60, tools: [], allowed_sources: [], cert_sha256: [], ...edit }} save={async v => { const { id, ...rest } = v; await api(`/api/partners/${edit.id ?? id}`, 'PUT', { ...rest, starts_on: v.starts_on ?? '', expires_on: v.expires_on ?? '' }); reload() }}>
      {!edit.id && <Form.Item label="编号" field="id" extra="登记后不能改" rules={[{ required: true, match: /^[a-z0-9][a-z0-9_-]{0,31}$/, message: '小写字母、数字和横线，最多 32 位' }]}><Input /></Form.Item>}<Form.Item label="名称" field="name" rules={need('请填写名称')}><Input maxLength={80} /></Form.Item><Form.Item label="联系人" field="contact"><Input maxLength={200} /></Form.Item><Form.Item label="合同编号" field="contract"><Input maxLength={80} /></Form.Item>
      <Form.Item label="合同开始" field="starts_on"><DatePicker style={{ width: '100%' }} /></Form.Item><Form.Item label="合同到期" field="expires_on" extra="过了这一天全部拒绝"><DatePicker style={{ width: '100%' }} /></Form.Item>
      <Form.Item label="合同范围里的工具" field="tools" extra="选“服务编号/*”表示整个服务。除了这里，还要在规则里给它的 Agent 授权"><Select mode="multiple" allowClear options={d.tools} /></Form.Item><Form.Item label="允许的来源" field="allowed_sources" extra="IP 或网段，输入后按回车；不填表示不限"><Select mode="multiple" allowCreate /></Form.Item><Form.Item label="每分钟最多几次" field="per_minute" extra="每个网关实例各算各的"><InputNumber min={1} max={100000} /></Form.Item>
      <Form.Item label="客户端证书指纹（SHA-256）" field="cert_sha256" extra={d.cert ? '填了就要对得上才放行' : '入口还没有开证书校验，先不要填'}><Select mode="multiple" allowCreate disabled={!d.cert} /></Form.Item></Dialog>}</Card>
}

const HOW: Record<string, string> = { pass: '放行，只记数', confirm: '要确认', block: '拒绝' }

/** 语言（FR-45）。 */
export function Languages({ user }: { user: User }) {
  const { data: d, error, reload } = useData<any>('/api/languages', 20000), [edit, setEdit] = useState(false), ask = useAsk(), sys = may(user, 'languages'), sec = may(user, 'languagerule')
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const odd = d.items.filter((l: any) => !l.supported), flip = (l: any) => ask({ title: `${l.on ? '关闭' : '打开'}${l.name}`, action: l.on ? '关闭' : '打开', danger: l.on, done: '已保存，几秒内生效', impact: <p>{l.on ? `含${l.name}的内容只跑规则，不再送检测模型，换了说法的攻击可能认不出来。` : `含${l.name}的内容重新送检测模型。`}</p>, run: async reason => { await api('/api/languages/switch', 'POST', { off: d.items.filter((x: any) => x.supported && (x.id === l.id ? x.on : !x.on)).map((x: any) => x.id), reason }); reload() } })
  return <><Failed error={error} retry={reload} />{d.uncovered > 0 && <Alert type="warning" style={{ marginBottom: 16 }} content={`近 7 天有 ${(d.uncovered * 100).toFixed(1)}% 的请求含有没有语言包的语言，检测不到其中的攻击。`} />}
    <Card><Title extra={sec && <Button onClick={() => setEdit(true)}>没有语言包的怎么处理</Button>}>语言</Title><p className="muted" style={{ marginBottom: 16 }}>近 7 天检查了 {d.total} 次。一次请求里有几种语言，就各算一次。泰文、印地文等还没有语言包，只认得出来。</p>
      <Table rowKey="id" data={d.items} pagination={false} scroll={{ x: 640 }} columns={[{ title: '语言', dataIndex: 'name' }, { title: '检测', render: (_, l: any) => l.supported ? l.on ? <Tag size="small" color="green">规则和模型</Tag> : <Tag size="small" color="orange">只有规则</Tag> : <Tag size="small">没有语言包</Tag> }, { title: '近 7 天', render: (_, l: any) => l.calls ? `${l.calls} 次，${(l.share * 100).toFixed(1)}%` : <span className="muted">没有</span> },
        { title: '怎么处理', render: (_, l: any) => l.supported ? sys ? <Switch size="small" checked={l.on} checkedText="开" uncheckedText="关" aria-label={`${l.name}的检测模型`} onChange={() => flip(l)} /> : l.on ? '开' : '关' : HOW[l.action] }]} /></Card>
    {d.notes.length > 0 && <Card><Title>没覆盖到的请求</Title><Table rowKey={(r: any) => r.day + r.lang + r.app_id} size="small" data={d.notes} pagination={pages(10, true)} scroll={{ x: 560 }} columns={[{ title: '日期（UTC）', dataIndex: 'day' }, { title: '语言', render: (_, r: any) => d.items.find((l: any) => l.id === r.lang)?.name ?? r.lang }, { title: '应用', dataIndex: 'app_id', render: v => v || '没有' }, { title: '次数', dataIndex: 'calls' }, { title: '最近', render: (_, r: any) => <Time v={r.last_ts} /> }]} /></Card>}
    {edit && <Dialog title="没有语言包的语言怎么处理" done="已保存，几秒内生效" onClose={() => setEdit(false)} init={{ default: d.default, actions: Object.fromEntries(odd.map((l: any) => [l.id, l.action])) }} save={async v => { await api('/api/languages/actions', 'POST', v); reload() }}>
      <Alert type="info" style={{ marginBottom: 16 }} content={<>选了拒绝或要确认后，还要把规则<Link href="#/rules/c1.language">没有语言包的语言</Link>切到阻断才生效。对话没有确认的步骤，“要确认”按拒绝处理。</>} />{odd.map((l: any) => <Form.Item key={l.id} label={l.name} field={`actions.${l.id}`}><Select options={Object.entries(HOW).map(([value, label]) => ({ value, label }))} /></Form.Item>)}<Form.Item label="以后新认出来的" field="default"><Select options={Object.entries(HOW).map(([value, label]) => ({ value, label }))} /></Form.Item><Reason /></Dialog>}</>
}

/** 大文件和重要文件（FR-46），放在 DLP 页下面。 */
export function FileRules({ user }: { user: User }) {
  const { data: d, error, reload } = useData<any>('/api/files', 20000), [edit, setEdit] = useState<any>(null), [marked, setMarked] = useState<any[]>([]), [note, setNote] = useState(''), file = useRef<HTMLInputElement>(null), toast = useToast()
  if (!d) return error ? <Card><Failed error={error} retry={reload} /></Card> : null
  const open = () => { setMarked(d.marked); setNote(''); setEdit(d) }
  const load = async (f?: File) => { if (!f) return; try { const r = await upload('/api/files/import', f); setMarked(r.marked); setNote(''); toast(`读到 ${r.marked.length} 个文件`) } catch (e) { setNote((e as Error).message) } if (file.current) file.current.value = '' }
  return <Card><Title extra={may(user, 'dlp') && <Button disabled={!!d.pending} onClick={open}>修改</Button>}>大文件和重要文件</Title>
    {d.pending && <Alert type="info" style={{ marginBottom: 12 }} content={<>{d.pending.by} 提交的改动在等流程审批。<Link href="#/rules/changes">去查看</Link></>} />}
    <p className="muted" style={{ marginBottom: 12 }}>看不出内容的附件，按大小、类型和重要文件清单判断。是观察还是拦截，由规则<Link href="#/rules/c4.file-metadata">大文件和重要文件</Link>的模式决定。</p>
    <p>大小上限：{d.max_mb ? `${d.max_mb} MB` : '不限'}</p><p>不许发送的类型：{d.types.map((t: string) => d.kinds[t]).join('、') || '没有'}</p><p>重要文件清单：{d.marked.length} 个，{d.from_level} 级及以上不许发送</p>
    {edit && <Dialog title="大文件和重要文件" ok="提交审批" done="已提交审批" onClose={() => setEdit(null)} init={{ max_mb: d.max_mb, types: d.types, from_level: d.from_level }} save={async v => { await api('/api/files', 'POST', { ...v, marked }); reload() }}>
      <Form.Item label="大小上限（MB）" field="max_mb" extra="0 表示不限"><InputNumber min={0} max={1024} precision={0} /></Form.Item><Form.Item label="不许发送的类型" field="types"><Checkbox.Group options={Object.entries(d.kinds).map(([value, label]) => ({ value, label: label as string }))} /></Form.Item>
      <Form.Item label="重要文件从几级开始不许发送" field="from_level"><Select options={[1, 2, 3, 4, 5].map(value => ({ value, label: `${value} 级` }))} /></Form.Item><Form.Item label={`重要文件清单（${marked.length} 个）`} extra="CSV，每行写：SHA-256 指纹,名称,级别。导入后整份替换。"><input ref={file} type="file" accept=".csv" hidden onChange={e => load(e.target.files?.[0])} /><Button onClick={() => file.current?.click()}>导入清单</Button>{note && <p className="danger">{note}</p>}</Form.Item><Reason /></Dialog>}</Card>
}
