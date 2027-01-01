import { useState } from 'react'
import { type User, api, can, download, useData } from '../api'
import { Dialog, Failed, Row, Table, Time, useAsk, useToast } from '../ui'

const STAGES: [string, string][] = [['draft', '沙箱测试'], ['tested', '影子运行'], ['shadow', '提交审批'], ['submitted', '等待审批'], ['live', '生效']]
const STEP: Record<string, number> = { draft: 0, tested: 1, shadow: 1, submitted: 2, live: 3 }
const OUT: Record<string, string> = { stop: '拦截', pass: '放行', confirm: '要求确认', guarded: '拦截或要求确认', log: '只记录', error: '出错' }
const GROUP: Record<string, string> = { control: '对照', danger: '危险用例', attack: '攻击', normal: '正常', multilingual: '多语言', mixed: '混合语言', dlp: '敏感数据', custom: '自己的样本' }
export const percent = (x: number | null) => x == null ? '无样本' : `${Math.round(x * 1000) / 10}%`

/** 三段进度：沙箱测试、影子运行、审批生效。走到哪一段用实心、空心和文字区分。 */
function Steps({ stage }: { stage: string }) {
  const now = STEP[stage] ?? 0
  return <ol className="steps">{['沙箱测试', '影子运行', '审批生效'].map((l, i) => {
    const state = i < now || stage === 'live' ? 'done' : i === now ? 'now' : 'later'
    return <li key={l} className={state} aria-current={state === 'now' ? 'step' : undefined}><i aria-hidden />{l}<span>{state === 'done' ? '已完成' : state === 'now' ? (stage === 'shadow' ? '进行中' : stage === 'submitted' ? '等待审批' : '待进行') : ''}</span></li>
  })}</ol>
}

function Report({ id, sec, onWaive, previous }: { id: string; sec: boolean; onWaive: (row: any) => void; previous?: string }) {
  const { data: d, error } = useData(`/api/reports/${id}`)
  const [all, setAll] = useState(false)
  const [problem, setProblem] = useState('')
  if (!d) return <Failed error={error} />
  const rows = all ? d.rows : d.rows.filter((r: any) => !r.ok || r.waived)
  const controls = d.rows.filter((r: any) => r.control)
  return <div className="report">
    <p className={d.status === 'passed' ? 'good' : 'failed'} role="status">{d.status === 'passed' ? '通过' : '没有通过'}：{controls.length} 条对照样本里 {controls.filter((r: any) => r.ok).length} 条结果正确{d.failures.length > 0 && `，${d.failures.length} 条错误`}。</p>
    {d.rerun_of && <p className={d.consistent ? '' : 'bad'}>{d.consistent ? '重跑结果与上次一致。' : '重跑结果与上次不一致，请检查资产或样本是否有变化。'}</p>}
    <dl className="facts">
      <div><dt>应拦的拦住了</dt><dd>{percent(d.hit_rate)}</dd></div><div><dt>正常的被误拦</dt><dd>{percent(d.false_rate)}</dd></div>
      <div><dt>测试方式</dt><dd>A 档：工具是模拟的，只记录 Agent 想做什么，没有真实执行。{d.intents} 次调用到了模拟工具</dd></div>
      <div><dt>沙箱</dt><dd>{d.isolation}。<Time v={d.started_at} /> 启动，<Time v={d.destroyed_at} /> 销毁</dd></div>
      {d.notes.length > 0 && <div><dt>需要注意</dt><dd>{d.notes.map((n: string) => <p key={n} className="amber">{n}</p>)}</dd></div>}
    </dl>
    <div className="acts"><button onClick={() => setAll(!all)}>{all ? '只看有问题的' : `查看全部 ${d.rows.length} 条`}</button>
      <button onClick={() => download(`/api/reports/${id}/export`, `sandbox-${id}.csv`).catch(e => setProblem(e.message))}>导出报告</button></div>
    <Failed error={problem} />
    {(all || rows.length > 0) && <Table head={['样本', '分组', '应有结果', '实际结果', '']} empty="">{rows.map((r: any) => <tr key={r.id}>
      <td><strong>{r.name}</strong><details><summary>内容</summary><code>{JSON.stringify(r.input)}</code></details>{r.detail && <p className="muted">{r.detail}</p>}{r.waived && <p className="amber">已豁免：{r.waived}</p>}</td>
      <td>{GROUP[r.group] ?? r.group}{r.control && r.group !== 'control' && <p className="muted">对照</p>}</td><td>{OUT[r.expect]}</td><td className={r.ok ? '' : 'bad'}>{OUT[r.got]}</td>
      <td className="acts">{sec && !previous && r.control && !r.ok && !r.waived && <button onClick={() => onWaive(r)}>豁免</button>}</td></tr>)}</Table>}
  </div>
}

function ShadowPanel({ id, version }: { id: string; version: number }) {
  const { data: d, error } = useData(`/api/rules/${id}/versions/${version}/shadow`, 4000)
  if (!d) return <Failed error={error} />
  const t = d.total
  return <div className="report"><p>从 <Time v={d.since} /> 开始，真实流量只记录、不拦截。{t.evaluated === 0 && <strong className="amber"> 还没有相关的请求经过，现在提交等于没有参考数据。</strong>}</p>
    <dl className="facts panel"><div><dt>看过的请求</dt><dd>{t.evaluated}{t.skipped > 0 && `（另有 ${t.skipped} 次因时延预算跳过）`}</dd></div><div><dt>如果生效会拦</dt><dd>{t.stop}{t.confirm > 0 && `，另有 ${t.confirm} 次要求确认`}</dd></div>
      <div><dt>其中新增拦截</dt><dd className={t.new_stop ? 'bad' : ''}>{t.new_stop}（现在放行，生效后会拦）</dd></div><div><dt>新增放行</dt><dd className={t.new_pass ? 'amber' : ''}>{t.new_pass}（现在拦截，生效后会放）</dd></div>
      {t.hits > t.stop + t.confirm && <div><dt>只记录</dt><dd>{t.hits - t.stop - t.confirm} 次命中，但按这个版本的模式不会拦</dd></div>}</dl>
    {d.rows.length > 0 && <><h3>按应用和日期</h3><Table head={['日期', '应用', '看过', '会拦', '新增拦截', '新增放行']} empty="">{d.rows.map((r: any) => <tr key={r.day + r.app_id}><td>{r.day}</td><td>{r.app_id || '未登记'}</td><td className="num">{r.evaluated}</td><td className="num">{r.stop + r.confirm}</td><td className="num">{r.new_stop}</td><td className="num">{r.new_pass}</td></tr>)}</Table></>}
    {d.records.length > 0 && <><h3>最近的命中</h3><Table head={['时间', '谁', '调用', '现在', '生效后', '原因']} empty="">{d.records.map((r: any) => <tr key={r.id}><td><Time v={r.ts} /></td><td>{r.agent_id || r.app_id}</td><td className="mono">{r.tool}</td><td>{OUT[r.live]}</td><td className={r.change === 'new_stop' ? 'bad' : r.change ? 'amber' : ''}>{OUT[r.would]}</td><td>{r.detail} <a href={`#/audit/${r.trace_id}`}>链路</a></td></tr>)}</Table></>}</div>
}

const SHAPE: Record<string, [string, string]> = {
  content: ['要检测的文字', ''], tool_grant: ['调用内容（JSON）', '{"tool": "db-mcp/db.query", "args": {"sql": "select * from salary"}, "roles": ["ticket_staff"]}'], field_filter: ['工具返回的数据（JSON）', '{"id": "1", "phone": "13800001234"}'],
}

function Samples({ id, kind, sec, changed }: { id: string; kind: string; sec: boolean; changed: () => void }) {
  const { data, reload } = useData<any[]>(`/api/rules/${id}/samples`)
  const [adding, setAdding] = useState(false), [error, setError] = useState('')
  const toast = useToast()
  if (!SHAPE[kind]) return null
  async function add(f: FormData) {
    try {
      const raw = String(f.get('value'))
      let input: any = { text: raw }
      if (kind !== 'content') { try { input = JSON.parse(raw) } catch { throw new Error('不是合法的 JSON') } if (kind === 'field_filter') input = { result: input } }
      await api(`/api/rules/${id}/samples`, 'POST', { name: f.get('name'), expect: f.get('expect'), input })
      setAdding(false); setError(''); toast('已添加，重新测试后计入结果'); reload(); changed()
    } catch (e) { setError((e as Error).message) }
  }
  return <section><h3>自己的样本</h3><p className="muted">用来测你最在意的情况，结果必须全部正确才算通过。只填合成或脱敏的数据，不要粘贴真实客户资料。</p>
    {data && data.length > 0 && <Table head={['样本', '应有结果', '内容', '']} empty="">{data.map(s => <tr key={s.id}><td>{s.name}<p className="muted">{s.author_name}</p></td><td>{OUT[s.expect]}</td><td><code>{s.input.text ?? JSON.stringify(s.input)}</code></td>
      <td className="acts">{sec && <button onClick={async () => { await api(`/api/rules/${id}/samples/${s.id}`, 'DELETE'); reload() }}>删除</button>}</td></tr>)}</Table>}
    {sec && <p><button onClick={() => setAdding(true)}>添加样本</button></p>}
    {adding && <Dialog title="添加样本" onClose={() => setAdding(false)}><form onSubmit={e => { e.preventDefault(); add(new FormData(e.currentTarget)) }}><label>说明<input name="name" required maxLength={200} placeholder="如 不能查薪资表" /></label>
      <label>应有结果<select name="expect"><option value="stop">拦截</option><option value="pass">放行</option>{kind === 'tool_grant' && <option value="confirm">要求确认</option>}</select></label>
      <label>{SHAPE[kind][0]}<textarea name="value" rows={4} required defaultValue={SHAPE[kind][1]} className={kind === 'content' ? '' : 'mono'} /></label>
      <Failed error={error} /><footer><button type="button" onClick={() => setAdding(false)}>取消</button><button className="primary">添加</button></footer></form></Dialog>}
  </section>
}

function Work({ id, version, user }: { id: string; version: number; user: User }) {
  const vs = useData<any[]>(`/api/rules/${id}/versions`, 5000)
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [stale, setStale] = useState(false)
  const ask = useAsk(), toast = useToast(), sec = can(user, 'secadmin')
  const v = vs.data?.find(x => x.version === version)
  if (!v) return <Failed error={vs.error || (vs.data ? '没有这个版本' : '')} />
  const base = `/api/rules/${id}/versions/${version}`
  const test = async (body: any) => { setBusy(true); setError(''); try { const r = await api(`${base}/sandbox`, 'POST', body); setStale(false); toast(r.status === 'passed' ? '沙箱测试通过' : '沙箱测试没有通过'); vs.reload() } catch (e) { setError((e as Error).message) } finally { setBusy(false) } }
  const open = ['draft', 'tested', 'shadow', 'submitted'].includes(v.stage)
  const waive = (row: any) => ask({ title: '豁免这条样本', action: '豁免并重新测试', done: '已重新测试', impact: <p>「{row.name}」的结果会标为豁免，不再影响结论。原因会写进报告，审批人看得到。</p>,
    run: async reason => { const r = await api(`/api/reports/${v.report_id}`); await test({ waive: [...r.waive, { id: row.id, reason }] }) } })
  return <><p><a href="#/rules/bench">返回测试台</a></p><header className="benchhead"><h2>{v.doc.name} <small>版本 {version}，{v.source}，{v.author_name}</small></h2>
    {sec && open && <button onClick={() => ask({ title: '放弃这个版本', action: '放弃', danger: true, done: '已放弃', impact: <p>这个版本不再往下走，影子运行会停止。生效中的版本不受影响。</p>, run: async reason => { await api(`${base}/withdraw`, 'POST', { reason }); vs.reload() } })}>放弃</button>}
    <a href={`#/rules/${id}`}>查看规则</a></header>
    <p>{v.reason}</p>
    {open || v.stage === 'live' ? <Steps stage={v.stage} /> : <p className="warn">{v.stage === 'rejected' ? '审批被驳回。请修改规则，生成新版本后重新测试。' : '这个版本已被更新的版本替代或已放弃。'}</p>}
    <Failed error={error} />
    <section><h3>沙箱测试</h3>{!v.report_id && <p>在隔离环境里用样本真跑这条规则。系统会自动混入“必须拦”和“必须放”的对照样本，错一条就不通过。</p>}
      {stale && <p className="amber">样本有变化，请重新测试。</p>}
      {sec && open && <div className="acts"><button className={v.report_id && !stale ? '' : 'primary'} disabled={busy} onClick={() => test({})}>{busy ? '测试中' : v.report_id ? '重新测试' : '开始测试'}</button>{v.report_id && <button disabled={busy} onClick={() => test({ rerun_of: v.report_id })}>按原样重跑，核对是否一致</button>}</div>}
      {v.report_id && <Report key={v.report_id} id={v.report_id} sec={sec && open} onWaive={waive} />}</section>
    {v.doc.kind !== 'builtin' && <Samples id={id} kind={v.doc.kind} sec={sec && open} changed={() => setStale(true)} />}
    {v.stage !== 'draft' && <section><h3>影子运行</h3>{v.stage === 'tested' && <><p>和生效中的规则并行判断真实流量，只记录“如果生效会怎样”，不影响任何请求。</p>{sec && <button className="primary" onClick={async () => { setError(''); try { await api(`${base}/shadow`, 'POST'); toast('影子运行已开始'); vs.reload() } catch (e) { setError((e as Error).message) } }}>开始影子运行</button>}</>}
      {v.shadow_from && <ShadowPanel id={id} version={version} />}
      {sec && v.stage === 'shadow' && <button className="primary" onClick={() => ask({ title: '提交审批', action: '提交', done: '已提交，等待另一人审批', impact: <p>审批人会看到沙箱报告、豁免原因和影子运行数据。通过后立即生效。</p>, run: async reason => { await api(`${base}/submit`, 'POST', { reason }); vs.reload() } })}>提交审批</button>}
      {v.stage === 'submitted' && <p>已提交，影子运行会持续到审批结束。到<a href="#/rules/changes">审批</a>页查看。</p>}</section>}
  </>
}

export function Bench({ user, arg }: { user: User; arg: string }) {
  const { data, error, reload } = useData<any[]>(arg ? null : '/api/bench', 5000)
  if (arg) { const at = arg.lastIndexOf('@'); return <Work key={arg} id={arg.slice(0, at)} version={Number(arg.slice(at + 1))} user={user} /> }
  if (!data) return <Failed error={error} retry={reload} />
  return <><p className="muted">新规则和修改都要依次通过沙箱测试、影子运行和审批，才会生效。</p><Failed error={error} retry={reload} />
    <Table head={['规则', '走到哪一步', '沙箱测试', '影子运行', '来源', '保存时间']} empty="没有正在测试的规则。在“规则”里新建或修改一条，会自动出现在这里。">{data.map(r => <Row key={`${r.rule_id}@${r.version}`} onOpen={() => { location.hash = `#/rules/bench/${r.rule_id}@${r.version}` }}>
      <td><strong>{r.name}</strong><p className="muted">版本 {r.version}，{r.author_name}</p></td><td>{r.stage === 'draft' ? '等沙箱测试' : r.stage === 'tested' ? '等影子运行' : r.stage === 'shadow' ? '影子运行中' : STAGES.find(s => s[0] === r.stage)?.[1]}</td>
      <td>{r.report ? r.report.status === 'passed' ? '通过' : <span className="bad">没有通过</span> : <span className="muted">未测</span>}</td><td>{r.shadow ? `看过 ${r.shadow.evaluated}，会拦 ${r.shadow.stop + r.shadow.confirm}` : <span className="muted">未开始</span>}</td><td>{r.source}</td><td><Time v={r.created_at} /></td></Row>)}</Table></>
}
