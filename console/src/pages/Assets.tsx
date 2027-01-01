import { useState } from 'react'
import { type User, api, can, download, useData } from '../api'
import { DEST, Dialog, Failed, Table, Tabs, Time, useAsk, useToast } from '../ui'

const STATUS: Record<string, string> = { approved: '已通过', pending: '待审核', blocked: '已封禁', active: '正常', suspended: '已冻结' }
const Status = ({ v }: { v: string }) => <span className={`status status-${v}`}>{STATUS[v] ?? v}</span>

type Field = [key: string, label: string, kind?: 'bool' | 'list' | Record<string, string>, hint?: string]
const FORMS: Record<string, Field[]> = {
  apps: [['id', '编号'], ['name', '名称'], ['owner', '负责人'], ['data_level', '数据级别'], ['model', '所用模型'],
    ['template', '类型', { external: '对外服务', internal: '内部办公', dev: '研发', saas: 'SaaS 内置' }],
    ['destination', '输出去向', { employee: '内部员工', customer: '外部客户', saas: '第三方 SaaS' }],
    ['upstream_base_url', '模型地址', undefined, '例如 https://模型服务/v1'], ['credential_ref', '模型凭据引用', undefined, '只写引用，例如 env:MODEL_KEY'],
    ['on_failure', '检测不可用时', { open: '放行并记录', closed: '拒绝' }], ['block_message', '拦截话术']],
  agents: [['id', '编号'], ['name', '名称'], ['app_id', '所属应用'], ['owner', '负责人'], ['purpose', '用途'], ['client_id', '客户端身份', undefined, '身份系统里的 OAuth 客户端编号'],
    ['allowed_servers', '可用的 MCP 服务', 'list', '逗号分隔']],
  servers: [['id', '编号'], ['name', '名称'], ['owner', '负责人'], ['upstream_url', '服务地址'], ['credential_ref', '凭据引用', undefined, '只写引用，例如 env:ERP_TOKEN'], ['data_level', '数据级别'],
    ['external', '第三方提供', 'bool'], ['untrusted_content', '会返回网页、邮件等外部内容', 'bool']],
}

function Edit({ kind, item, onClose, onSaved }: { kind: string; item: any; onClose: () => void; onSaved: () => void }) {
  const [error, setError] = useState('')
  const toast = useToast()
  async function save(f: FormData) {
    const body: any = {}
    for (const [k, , t] of FORMS[kind]) {
      const v = String(f.get(k) ?? '').trim()
      body[k] = t === 'bool' ? f.get(k) === 'on' : t === 'list' ? v.split(/[,，\s]+/).filter(Boolean) : v
    }
    try { await api(`/api/${kind}/${encodeURIComponent(body.id)}`, 'PUT', body); toast('已保存'); onSaved(); onClose() } catch (e) { setError((e as Error).message) }
  }
  return <Dialog title={item.id ? `编辑 ${item.id}` : '新建'} onClose={onClose}><form onSubmit={e => { e.preventDefault(); save(new FormData(e.currentTarget)) }} className="grid">
    {FORMS[kind].map(([k, label, t, hint]) => t === 'bool' ? <label key={k} className="check"><input type="checkbox" name={k} defaultChecked={item[k]} />{label}</label>
      : <label key={k}>{label}{typeof t === 'object' ? <select name={k} defaultValue={item[k]}>{Object.entries(t).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
        : <input name={k} defaultValue={Array.isArray(item[k]) ? item[k].join(', ') : item[k]} readOnly={k === 'id' && !!item.id} required={['id', 'name', 'client_id', 'upstream_url'].includes(k)} placeholder={hint} />}</label>)}
    <Failed error={error} /><footer><button type="button" onClick={onClose}>取消</button><button className="primary">保存</button></footer>
  </form></Dialog>
}

function Server({ s, user, reload }: { s: any; user: User; reload: () => void }) {
  const ask = useAsk(), toast = useToast()
  const [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const sec = can(user, 'secadmin'), edit = can(user, 'sysadmin', 'secadmin')
  const act = async (f: () => Promise<unknown>, msg: string) => { setBusy(true); setError(''); try { await f(); toast(msg); reload() } catch (e) { setError((e as Error).message) } finally { setBusy(false) } }
  const patch = (t: any, body: any) => api(`/api/servers/${s.id}/tools/${encodeURIComponent(t.name)}`, 'PATCH', body)
  const review = (t: any) => ask({
    title: `审核通过 ${t.name}`, action: '审核通过', done: `${t.name} 已通过审核`,
    impact: <>{t.findings?.length > 0 && <p className="bad">描述里发现可疑内容：{t.findings.join('、')}。确认是正常升级再通过。</p>}<p>通过后，登记的指纹更新为当前描述，Agent 可以按授权调用它。</p></>,
    run: async reason => { await patch(t, { status: 'approved', fingerprint: (t.candidate ?? t).fingerprint, reason }); reload() },
  })
  return <article className="server"><header><h3>{s.id} <small>{s.name}</small></h3><Status v={s.status} />
    {edit && <button disabled={busy} onClick={() => act(() => api(`/api/servers/${s.id}/discover`, 'POST'), '工具清单已更新')}>读取工具清单</button>}
    {sec && s.status !== 'approved' && <button onClick={() => ask({ title: `审核通过 ${s.id}`, action: '审核通过', done: `${s.id} 已通过审核`, impact: <p>通过后，Agent 可以经网关连接这个服务。每个工具仍要单独审核和授权。</p>, run: async reason => { await api(`/api/servers/${s.id}/approve`, 'POST', { reason }); reload() } })}>审核通过</button>}
    {sec && s.status !== 'blocked' && <button className="danger" onClick={() => ask({ title: `封禁 ${s.id}`, action: '封禁', danger: true, done: `${s.id} 已封禁`, impact: <p>所有 Agent 对 {s.name} 的调用会立即被拒绝，不受观察模式影响。</p>, run: async reason => { await api(`/api/servers/${s.id}/block`, 'POST', { reason }); reload() } })}>封禁</button>}
  </header>
    <p className="muted">{s.owner || '没有负责人'}，{s.external ? '第三方提供' : '内部服务'}，{s.untrusted_content || s.external ? '返回内容查间接注入' : '返回内容只查敏感信息'}，数据级别 {s.data_level || '未填'}，<span className="mono">{s.upstream_url}</span></p>
    <Failed error={error} />
    <Table head={['工具', '状态', '风险标记', '检测不可用时', '']} empty={edit ? '还没有工具。点“读取工具清单”从服务取回。' : '还没有读取工具清单。'}>{s.tools.map((t: any) =>
      <tr key={t.name}><td className="tool"><strong className="mono">{t.name}</strong>
        {t.candidate ? <div className="diff"><p><del>{t.description || '（无描述）'}</del></p><p><ins>{t.candidate.description || '（无描述）'}</ins></p></div> : <p>{t.description}</p>}
        {t.findings?.length > 0 && <p className="bad">可疑：{t.findings.join('、')}</p>}
        {t.duplicate_of && <p className="amber">与 {t.duplicate_of} 的工具同名，可能是冒充</p>}</td>
        <td><Status v={t.status} />{t.candidate && <p className="amber">描述已变，调用已暂停</p>}</td>
        <td>{[t.high_risk && '高风险', t.outbound && `对外发送（${DEST[t.destination] ?? t.destination}）`].filter(Boolean).join('、') || <span className="muted">无</span>}
          {sec && <p><label className="check"><input type="checkbox" checked={t.high_risk} onChange={e => act(() => patch(t, { high_risk: e.target.checked }), '已更新')} />高风险</label>
            <label className="check"><input type="checkbox" checked={t.outbound} onChange={e => act(() => patch(t, { outbound: e.target.checked }), '已更新')} />对外发送</label></p>}</td>
        <td>{sec ? <select aria-label={`${t.name} 检测不可用时`} value={t.on_failure} onChange={e => act(() => patch(t, { on_failure: e.target.value }), '已更新')}><option value="open">放行并记录</option><option value="closed">拒绝</option></select> : t.on_failure === 'open' ? '放行并记录' : '拒绝'}</td>
        <td className="acts">{sec && (t.status !== 'approved' || t.candidate) && <button onClick={() => review(t)}>审核</button>}
          {sec && t.status !== 'blocked' && <button className="danger" onClick={() => ask({ title: `封禁 ${t.name}`, action: '封禁', danger: true, done: `${t.name} 已封禁`, impact: <p>所有 Agent 都不能再调用这个工具，不受观察模式影响。</p>, run: async reason => { await patch(t, { status: 'blocked', reason }); reload() } })}>封禁</button>}</td></tr>)}</Table>
  </article>
}

export function Assets({ user, arg }: { user: User; arg: string }) {
  const tab = ['apps', 'agents', 'servers', 'discovered'].includes(arg) ? arg : 'apps'
  const { data: d, error, reload } = useData('/api/assets', 10000)
  const [edit, setEdit] = useState<{ kind: string; item: any } | null>(null)
  const [key, setKey] = useState<{ id: string; key: string } | null>(null)
  const [problem, setProblem] = useState('')
  const ask = useAsk()
  const sys = can(user, 'sysadmin'), sec = can(user, 'secadmin')
  if (!d) return <Failed error={error} retry={reload} />
  const fresh = d.discovered.filter((x: any) => x.status === 'new')
  return <>
    <header className="page"><h1>资产</h1>
      <button onClick={() => download('/api/assets.csv', 'assets.csv').catch(e => setProblem(e.message))}>导出 CSV</button>
      {(sys || sec && tab === 'servers') && tab !== 'discovered' && <button className="primary" onClick={() => setEdit({ kind: tab, item: tab === 'apps' ? { on_failure: 'open', template: 'internal', destination: 'employee' } : {} })}>新建</button>}</header>
    <Tabs value={tab} onChange={v => { location.hash = `#/assets/${v}` }} items={[['apps', '应用'], ['agents', 'Agent'], ['servers', 'MCP 服务', d.servers.flatMap((s: any) => s.tools).filter((t: any) => t.status === 'pending').length], ['discovered', '待登记', fresh.length]]} />
    <Failed error={error || problem} />
    {tab === 'apps' && <Table head={['应用', '负责人', '数据级别', '模型', '输出去向', '网关 key', '']} empty="还没有登记应用。">{d.apps.map((a: any) =>
      <tr key={a.id}><td><strong>{a.id}</strong> {a.name}</td><td>{a.owner || <span className="amber">没有负责人</span>}</td><td>{a.data_level}</td><td>{a.model}</td><td>{DEST[a.destination]}</td>
        <td>{a.has_key ? '已生成' : <span className="muted">未生成</span>}</td>
        <td className="acts">{sys && <><button onClick={() => setEdit({ kind: 'apps', item: a })}>编辑</button>
          <button onClick={() => ask({ title: `给 ${a.id} 生成网关 key`, action: '生成', done: '已生成新 key', needReason: false, impact: <p>{a.has_key ? '旧 key 会立即失效，应用要换上新 key 才能继续调用。' : '应用用这个 key 访问 AI 网关。'}key 只显示一次。</p>, run: async () => { setKey({ id: a.id, key: (await api(`/api/apps/${a.id}/key`, 'POST')).key }); reload() } })}>生成 key</button></>}</td></tr>)}</Table>}
    {tab === 'agents' && <Table head={['Agent', '所属应用', '负责人', '用途', '可用服务', '状态', '']} empty="还没有登记 Agent。">{d.agents.map((a: any) =>
      <tr key={a.id}><td><strong>{a.id}</strong> {a.name}</td><td>{a.app_id}</td><td>{a.owner || <span className="amber">没有负责人</span>}</td><td>{a.purpose}</td><td className="mono">{a.allowed_servers.join(' ') || <span className="muted">不限</span>}</td><td><Status v={a.status} /></td>
        <td className="acts">{sys && <button onClick={() => setEdit({ kind: 'agents', item: a })}>编辑</button>}
          {sec && (a.status === 'active' ? <button className="danger" onClick={() => ask({ title: `冻结 ${a.id}`, action: '冻结', danger: true, done: `${a.id} 已冻结`, impact: <p>{a.name} 的所有 MCP 调用会立即被拒绝，包括员工通过它发起的任务。</p>, run: async reason => { await api(`/api/agents/${a.id}/suspend`, 'POST', { reason }); reload() } })}>冻结</button>
            : <button onClick={() => ask({ title: `恢复 ${a.id}`, action: '恢复', done: `${a.id} 已恢复`, impact: <p>{a.name} 可以重新按授权调用工具。</p>, run: async reason => { await api(`/api/agents/${a.id}/resume`, 'POST', { reason }); reload() } })}>恢复</button>)}</td></tr>)}</Table>}
    {tab === 'servers' && (d.servers.length ? d.servers.map((s: any) => <Server key={s.id} s={s} user={user} reload={reload} />) : <p className="empty">还没有登记 MCP 服务。新建后读取工具清单，再审核。</p>)}
    {tab === 'discovered' && <Table head={['名称', '类型', '来源', '次数', '最近出现', '说明', '']} empty="没有待登记的资产。有 Agent 调用没登记的服务，或没登记的 Agent 来调用时，会出现在这里。">{fresh.map((x: any) =>
      <tr key={x.key}><td className="mono">{x.name}</td><td>{x.kind === 'agent' ? 'Agent' : 'MCP 服务'}</td><td>{x.source}</td><td className="num">{x.count}</td><td><Time v={x.last_ts} /></td><td>{x.detail}</td>
        <td className="acts">{sys && <>{!x.name.startsWith('匿名') && <button onClick={() => setEdit(x.kind === 'agent' ? { kind: 'agents', item: { client_id: x.name } } : { kind: 'servers', item: { id: '', name: x.name } })}>登记</button>}
          <button onClick={() => ask({ title: '标记为误报', action: '标记误报', done: '已标记', impact: <p>{x.name} 不再显示在待登记里，已有的告警和审计不变。</p>, run: async reason => { await api('/api/discovered/ignore', 'POST', { key: x.key, reason }); reload() } })}>误报</button></>}</td></tr>)}</Table>}
    {edit && <Edit {...edit} onClose={() => setEdit(null)} onSaved={reload} />}
    {key && <Dialog title={`${key.id} 的网关 key`} onClose={() => setKey(null)}><p>请现在复制并存进凭据系统，关闭后无法再次查看。</p><p className="secret mono">{key.key}</p><footer><button className="primary" onClick={() => setKey(null)}>我已保存</button></footer></Dialog>}
  </>
}
