import { useState } from 'react'
import { type User, api, can, useData } from '../api'
import { ACTION, CHECKPOINTS, DEST, Dialog, Failed, MODE, Mode, Row, SEVERITY, Table, Tabs, Time, useAsk, useToast } from '../ui'

const KIND: Record<string, string> = { content: '内容检测', tool_grant: '工具授权', field_filter: '返回字段', builtin: '内置' }
const OPS: Record<string, string> = {
  equals_claim: '等于当前用户的', in: '只能是', not_in: '不是', matches: '符合格式', max: '不超过', min: '不低于', domain_in: '收件域名属于', domain_not_in: '收件域名不属于',
  path_within: '路径在目录内', sql_readonly: '是只读查询', exists: '必填',
}
const LISTS = ['in', 'not_in', 'domain_in', 'domain_not_in', 'path_within']
const CATEGORIES: [string, string][] = [['injection', '注入'], ['jailbreak', '越狱'], ['privilege_claim', '自称管理员'], ['indirect_injection', '间接注入'], ['hidden_text', '隐藏文字'], ['malicious_link', '可疑链接'], ['pii', '个人信息'], ['secret', '密钥和凭据'], ['guard', '检测模型判定']]
const SCOPE: [string, string][] = [['apps', '应用'], ['agents', 'Agent'], ['servers', 'MCP 服务'], ['tools', '工具'], ['user_roles', '员工角色'], ['destinations', '输出去向']]
const split = (s: FormDataEntryValue | null) => String(s ?? '').split(/[,，\n]+/).map(x => x.trim()).filter(Boolean)

const cond = (c: any) => `${c.arg} ${OPS[c.op]}${c.op === 'equals_claim' ? ` ${c.value}` : Array.isArray(c.value) ? ` ${c.value.join('、')}` : c.value != null ? ` ${c.value}` : ''}`

function Body({ r }: { r: any }) {
  const scope = SCOPE.filter(([k]) => r.scope?.[k]?.length).map(([k, l]) => [l, r.scope[k].map((x: string) => DEST[x] ?? x).join('、')])
  const rows: [string, any][] = [
    ['类型', `${CHECKPOINTS.find(c => c[0] === r.checkpoint)?.join(' ')}，${KIND[r.kind]}`], ['模式', <Mode v={r.mode} />],
    ...r.overrides.map((o: any) => [`对 ${[...o.apps, ...o.tools, ...o.user_roles].join('、')}`, <Mode v={o.mode} />] as [string, any]),
    ...(scope.length ? scope : [['适用范围', '全部']]) as [string, any][],
    ...(r.categories?.length ? [['检测类别', r.categories.map((c: string) => CATEGORIES.find(x => x[0] === c)?.[1] ?? c).join('、')]] : []) as [string, any][],
    ...(r.keywords?.length ? [['关键词', r.keywords.join('、')]] : []) as [string, any][], ...(r.kind === 'content' ? [['处置', ACTION[r.action]]] : []) as [string, any][],
    ...(r.kind === 'tool_grant' ? [['放行条件', r.allow_if.map(cond).join('；') || '无附加条件'], ['需发起人确认', r.always_confirm ? '每次都要' : r.confirm_if.map(cond).join('；') || '不需要'], ['Agent 自主调用', r.allow_autonomous ? '允许' : '不允许']] : []) as [string, any][],
    ...(r.allowed_fields?.length ? [['允许返回的字段', r.allowed_fields.join('、')]] : []) as [string, any][], ...(r.mask_fields?.length ? [['打码的字段', r.mask_fields.join('、')]] : []) as [string, any][],
    ['等级', SEVERITY[r.severity]], ...(r.enabled ? [] : [['启用', '已停用']]) as [string, any][],
  ]
  return <dl className="facts">{rows.map(([k, v], i) => <div key={i}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
}

function Conditions({ label, hint, value, onChange }: { label: string; hint: string; value: any[]; onChange: (v: any[]) => void }) {
  const set = (i: number, patch: any) => onChange(value.map((c, n) => n === i ? { ...c, ...patch } : c))
  return <fieldset className="wide"><legend>{label}</legend><p className="muted">{hint}</p>{value.map((c, i) => <div key={i} className="cond">
    <input aria-label="参数名" placeholder="参数名，如 to" value={c.arg} onChange={e => set(i, { arg: e.target.value })} required />
    <select aria-label="条件" value={c.op} onChange={e => set(i, { op: e.target.value, value: '' })}>{Object.entries(OPS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
    {!['sql_readonly', 'exists'].includes(c.op) ? <input aria-label="值" placeholder={LISTS.includes(c.op) ? '逗号分隔' : c.op === 'equals_claim' ? '令牌字段，如 customer_id' : '值'} value={Array.isArray(c.value) ? c.value.join(', ') : c.value ?? ''} onChange={e => set(i, { value: e.target.value })} required /> : <span />}
    <button type="button" onClick={() => onChange(value.filter((_, n) => n !== i))} aria-label="删除这个条件">×</button></div>)}
    <button type="button" onClick={() => onChange([...value, { arg: '', op: 'in', value: '' }])}>添加条件</button></fieldset>
}
const fix = (cs: any[]) => cs.map(c => ({ arg: c.arg.trim(), op: c.op, value: ['sql_readonly', 'exists'].includes(c.op) ? null : LISTS.includes(c.op) ? (Array.isArray(c.value) ? c.value : split(c.value)) : ['max', 'min'].includes(c.op) ? Number(c.value) : c.value }))

function Editor({ rule, onClose, onSaved }: { rule: any; onClose: () => void; onSaved: () => void }) {
  const [kind, setKind] = useState(rule.kind), [cp, setCp] = useState(rule.checkpoint)
  const [allow, setAllow] = useState<any[]>(rule.allow_if ?? []), [conf, setConf] = useState<any[]>(rule.confirm_if ?? []), [over, setOver] = useState<any[]>(rule.overrides ?? [])
  const [error, setError] = useState('')
  const toast = useToast()
  const isNew = !rule.id, builtin = kind === 'builtin'
  async function save(f: FormData) {
    const s = (k: string) => String(f.get(k) ?? '').trim()
    const body: any = {
      ...rule, id: s('id') || rule.id, name: s('name') || rule.name, kind, checkpoint: cp, mode: s('mode'), severity: s('severity'), enabled: f.get('enabled') === 'on',
      overrides: over.map(o => ({ ...o, apps: Array.isArray(o.apps) ? o.apps : split(o.apps) })).filter(o => o.apps.length || o.tools?.length || o.user_roles?.length || o.agents?.length || o.servers?.length),
    }
    if (!builtin) body.scope = Object.fromEntries(SCOPE.map(([k]) => [k, split(f.get(`scope.${k}`))]))
    if (kind === 'content') Object.assign(body, { categories: CATEGORIES.map(c => c[0]).filter(c => f.get(`cat.${c}`) === 'on'), keywords: split(f.get('keywords')), action: s('action') })
    if (kind === 'tool_grant') Object.assign(body, { allow_if: fix(allow), confirm_if: fix(conf), always_confirm: f.get('always_confirm') === 'on', allow_autonomous: f.get('allow_autonomous') === 'on' })
    if (kind === 'field_filter') Object.assign(body, { allowed_fields: split(f.get('allowed_fields')), mask_fields: split(f.get('mask_fields')) })
    for (const k of ['version', 'active', 'latest_version', 'source', 'pending_change', 'false_positives', 'hits', 'enforced']) delete body[k]
    try {
      const r = await api('/api/rules', 'POST', { rule: body, reason: s('reason') })
      toast(r.conflicts.length ? `已提交审批。提醒：${r.conflicts[0]}` : '已提交审批，由另一人通过后生效'); onSaved(); onClose()
    } catch (e) { setError((e as Error).message) }
  }
  const kinds: Record<string, [string, string][]> = { content: [['C1', '输入检测'], ['C3', '返回检测'], ['C4', '输出管控']], tool_grant: [['C2', '调用授权']], field_filter: [['C3', '返回检测']], builtin: [[cp, CHECKPOINTS.find(c => c[0] === cp)![1]]] }
  return <Dialog wide title={isNew ? '新建规则' : `修改 ${rule.name}`} onClose={onClose}><form className="grid" onSubmit={e => { e.preventDefault(); save(new FormData(e.currentTarget)) }}>
    {isNew && <><label>类型<select value={kind} onChange={e => { setKind(e.target.value); setCp(kinds[e.target.value][0][0]) }}>{['tool_grant', 'content', 'field_filter'].map(k => <option key={k} value={k}>{KIND[k]}</option>)}</select></label>
      <label>编号<input name="id" required pattern="[a-z0-9][a-z0-9._\-]+" placeholder="如 c2.erp-read" /></label></>}
    {!builtin && <><label>名称<input name="name" defaultValue={rule.name} required /></label><label>检查点<select value={cp} onChange={e => setCp(e.target.value)}>{kinds[kind].map(([k, l]) => <option key={k} value={k}>{k} {l}</option>)}</select></label></>}
    <label>模式<select name="mode" defaultValue={rule.mode}>{Object.entries(MODE).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
    <label>等级<select name="severity" defaultValue={rule.severity}>{Object.entries(SEVERITY).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
    <fieldset className="wide"><legend>按应用单独设置模式</legend>{over.map((o, i) => <div key={i} className="cond"><input aria-label="应用编号" placeholder="应用编号，逗号分隔" value={Array.isArray(o.apps) ? o.apps.join(', ') : o.apps} onChange={e => setOver(over.map((x, n) => n === i ? { ...x, apps: e.target.value } : x))} />
      <select aria-label="模式" value={o.mode} onChange={e => setOver(over.map((x, n) => n === i ? { ...x, mode: e.target.value } : x))}>{Object.entries(MODE).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select><span /><button type="button" aria-label="删除" onClick={() => setOver(over.filter((_, n) => n !== i))}>×</button></div>)}
      <button type="button" onClick={() => setOver([...over, { apps: '', mode: 'block' }])}>添加应用</button></fieldset>
    {!builtin && <fieldset className="wide"><legend>适用范围（不填表示不限）</legend><div className="grid">{SCOPE.filter(([k]) => kind === 'content' ? true : k !== 'destinations').map(([k, l]) => <label key={k}>{l}{k === 'user_roles' && (kind === 'tool_grant' ? '（* 为全部；不填则员工不能用）' : '')}<input name={`scope.${k}`} defaultValue={rule.scope?.[k]?.join(', ')} placeholder={k === 'tools' ? '服务编号/工具名' : undefined} /></label>)}</div></fieldset>}
    {kind === 'content' && <><fieldset className="wide"><legend>检测类别</legend>{CATEGORIES.map(([k, l]) => <label key={k} className="check"><input type="checkbox" name={`cat.${k}`} defaultChecked={rule.categories?.includes(k)} />{l}</label>)}</fieldset>
      <label>关键词<input name="keywords" defaultValue={rule.keywords?.join(', ')} placeholder="如 内部底价，逗号分隔" /></label>
      <label>命中后<select name="action" defaultValue={rule.action}>{Object.entries(ACTION).filter(([k]) => cp === 'C3' || !['strip', 'drop'].includes(k)).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label></>}
    {kind === 'tool_grant' && <><Conditions label="放行条件" hint="全部满足才放行，不满足即拒绝。" value={allow} onChange={setAllow} /><Conditions label="需要发起人确认的情况" hint="满足任意一条，就要发起人本人确认。" value={conf} onChange={setConf} />
      <label className="check"><input type="checkbox" name="always_confirm" defaultChecked={rule.always_confirm} />每次都要发起人确认</label><label className="check"><input type="checkbox" name="allow_autonomous" defaultChecked={rule.allow_autonomous} />允许 Agent 自主调用（没有员工发起）</label></>}
    {kind === 'field_filter' && <><label>允许返回的字段<input name="allowed_fields" defaultValue={rule.allowed_fields?.join(', ')} placeholder="如 id, contact.name" /></label><label>打码的字段<input name="mask_fields" defaultValue={rule.mask_fields?.join(', ')} placeholder="如 contact.phone" /></label></>}
    <label className="check"><input type="checkbox" name="enabled" defaultChecked={rule.enabled} />启用</label>
    <label className="wide">修改原因<textarea name="reason" rows={2} required minLength={2} /></label>
    <Failed error={error} /><footer><button type="button" onClick={onClose}>取消</button><button className="primary">提交审批</button></footer></form></Dialog>
}

function Detail({ r, user, reload }: { r: any; user: User; reload: () => void }) {
  const vs = useData<any[]>(`/api/rules/${r.id}/versions`)
  const [edit, setEdit] = useState(false)
  const ask = useAsk()
  const sec = can(user, 'secadmin'), back = () => { reload(); vs.reload() }
  return <aside aria-label="规则详情"><header><h2>{r.name}</h2><a className="close" href="#/rules" aria-label="关闭详情">×</a></header><p className="mono muted">{r.id}</p>{r.description && <p>{r.description}</p>}
    <Body r={r} />
    {r.pending_change && <p className="amber">有一个新版本在等审批。</p>}
    <div className="acts">{sec && <button onClick={() => setEdit(true)}>修改</button>}
      {can(user, 'secadmin', 'sysadmin') && r.active && (r.mode !== 'observe' || r.overrides.length > 0) && <button className="danger" onClick={() => ask({ title: '退回观察模式', action: '退回观察', danger: true, done: '已退回观察，几秒内在网关生效', impact: <p>「{r.name}」立即停止拦截，只记录。不需要审批，操作会留痕。已经拦截或放行的请求不受影响。</p>, run: async reason => { await api(`/api/rules/${r.id}/observe`, 'POST', { reason }); back() } })}>退回观察</button>}</div>
    <h3>版本</h3><Failed error={vs.error} /><ol className="versions">{vs.data?.map(v => <li key={v.version} className={v.active ? 'on' : ''}><p><strong>版本 {v.version}</strong> {v.active ? '生效中' : v.activated_at ? '曾经生效' : '未生效'} <Mode v={v.doc.mode} /></p>
      <p className="muted">{v.source}，{v.author_name}，<Time v={v.created_at} />{v.approved_by && `，审批：${v.approved_by}`}</p><p>{v.reason}</p>
      {sec && !v.active && v.activated_at && <button onClick={() => ask({ title: `回退到版本 ${v.version}`, action: '回退', danger: true, done: `已回退到版本 ${v.version}`, impact: <><p>回退后按版本 {v.version} 执行：</p><Body r={v.doc} /><p>只影响之后的请求，已拦截或已放行的请求撤不回来。</p></>, run: async reason => { await api(`/api/rules/${r.id}/rollback`, 'POST', { version: v.version, reason }); back() } })}>回退到这里</button>}</li>)}</ol>
    {edit && <Editor rule={r} onClose={() => setEdit(false)} onSaved={back} />}</aside>
}

function Changes({ user }: { user: User }) {
  const { data, error, reload } = useData<any[]>('/api/changes', 5000)
  const ask = useAsk()
  const STATE: Record<string, string> = { pending: '待审批', approved: '已通过', rejected: '已驳回', superseded: '已被新版本替代' }
  if (!data) return <Failed error={error} retry={reload} />
  const pend = data.filter(c => c.status === 'pending')
  const decide = (c: any, approve: boolean) => ask({ title: approve ? '通过并生效' : '驳回', action: approve ? '通过' : '驳回', danger: approve && c.new.mode === 'block', done: approve ? '已通过，几秒内在网关生效' : '已驳回',
    impact: <p>「{c.rule_name}」版本 {c.version}{approve ? '会立即生效' : '不会生效，当前版本不变'}。{approve && c.new.mode === 'block' && '这条规则会开始真正拦截。'}</p>, run: async comment => { await api(`/api/changes/${c.id}/decision`, 'POST', { approve, comment }); reload() } })
  return <>{pend.length === 0 && <p className="empty">没有等待审批的变更。</p>}
    {pend.map(c => <article key={c.id} className="change"><header><h3>{c.rule_name} <small>版本 {c.version}</small></h3><span className="muted">{c.author_name}，<Time v={c.created_at} /></span></header><p>{c.reason}</p>
      <div className="compare"><div><h4>{c.old ? '现在' : '现在没有这条规则'}</h4>{c.old && <Body r={c.old} />}</div><div><h4>改为</h4><Body r={c.new} /></div></div>
      {can(user, 'approver') && c.author !== user.id ? <div className="acts"><button onClick={() => decide(c, false)}>驳回</button><button className="primary" onClick={() => decide(c, true)}>通过</button></div> : <p className="muted">等待流程审批人处理，修改人不能审批自己的变更。</p>}</article>)}
    <section><h2>处理过的</h2><Table head={['规则', '版本', '结果', '修改人', '审批人', '时间']} empty="还没有处理过的变更。">{data.filter(c => c.status !== 'pending').map(c => <tr key={c.id}><td>{c.rule_name}</td><td className="num">{c.version}</td><td>{STATE[c.status]}</td><td>{c.author_name}</td><td>{c.decided_name ?? ''}</td><td><Time v={c.decided_at} /></td></tr>)}</Table></section></>
}

export function Rules({ user, arg }: { user: User; arg: string }) {
  const { data, error, reload } = useData<any[]>('/api/rules', 5000)
  const [creating, setCreating] = useState(false)
  const ask = useAsk()
  if (!data) return <Failed error={error} retry={reload} />
  const tab = arg === 'changes' ? 'changes' : 'rules', sel = data.find(r => r.id === arg), on = data.filter(r => r.active && (r.mode !== 'observe' || r.overrides.length))
  return <><header className="page"><h1>策略</h1>
    {can(user, 'secadmin', 'sysadmin') && on.length > 0 && <button className="danger" onClick={() => ask({ title: '全部退回观察模式', action: '全部退回观察', danger: true, done: '全部规则已退回观察', impact: <p>{on.length} 条规则立即停止拦截和告警，只记录。已封禁的服务、工具和已冻结的 Agent 不受影响。用于业务受影响时快速止损。</p>, run: async reason => { await api('/api/rules/observe-all', 'POST', { reason }); reload() } })}>全部退回观察</button>}
    {can(user, 'secadmin') && <button className="primary" onClick={() => setCreating(true)}>新建规则</button>}</header>
    <Tabs value={tab} onChange={t => { location.hash = t === 'changes' ? '#/rules/changes' : '#/rules' }} items={[['rules', '规则'], ['changes', '审批', data.filter(r => r.pending_change).length]]} />
    <Failed error={error} retry={reload} />
    {tab === 'changes' ? <Changes user={user} /> : <div className={sel ? 'split' : ''}><div>{CHECKPOINTS.map(([c, l]) => { const rs = data.filter(r => r.checkpoint === c); return rs.length > 0 && <section key={c}><h2>{c} {l}</h2>
      <Table head={['规则', '类型', '模式', '7 天命中', '其中已拦截', '误拦', '版本']} empty="">{rs.map(r => <Row key={r.id} active={r.id === arg} onOpen={() => { location.hash = `#/rules/${r.id}` }}><td><strong>{r.name}</strong>{!r.active && <p className="amber">还没生效</p>}{r.pending_change && r.active && <p className="amber">新版本待审批</p>}{!r.enabled && <p className="muted">已停用</p>}</td>
        <td>{KIND[r.kind]}</td><td><Mode v={r.mode} />{r.overrides.map((o: any, i: number) => <p key={i} className="muted">{[...o.apps, ...o.tools].join('、')} <Mode v={o.mode} /></p>)}</td><td className="num">{r.hits}</td><td className="num">{r.enforced}</td><td className="num">{r.false_positives}</td><td className="num">{r.version}</td></Row>)}</Table></section> })}</div>
      {sel && <Detail key={sel.id} r={sel} user={user} reload={reload} />}</div>}
    {creating && <Editor rule={{ kind: 'tool_grant', checkpoint: 'C2', mode: 'observe', severity: 'medium', enabled: true, action: 'log', overrides: [] }} onClose={() => setCreating(false)} onSaved={reload} />}</>
}
