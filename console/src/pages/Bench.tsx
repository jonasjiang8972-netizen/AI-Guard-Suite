import { Alert, Badge, Button, Card, Form, Input, Link, Modal, Popover, Radio, Select, Skeleton, Space, Steps, Table, Typography } from '@arco-design/web-react'
import { IconDownload, IconPlus } from '@arco-design/web-react/icon'
import { useState } from 'react'
import { type User, api, may, download, useData } from '../api'
import { Facts, Failed, Time, Title, openRow, pages, useAsk, useToast } from '../ui'

const STAGE: Record<string, string> = { draft: '等沙箱测试', tested: '等影子运行', shadow: '影子运行中', submitted: '等待审批', live: '生效' }
const STEP: Record<string, number> = { draft: 1, tested: 2, shadow: 2, submitted: 3, live: 4 }
export const OUT: Record<string, string> = { stop: '拦截', pass: '放行', confirm: '要求确认', guarded: '拦截或要求确认', log: '只记录', error: '出错' }
const GROUP: Record<string, string> = { control: '对照', danger: '危险用例', attack: '攻击', normal: '正常', multilingual: '多语言', mixed: '混合语言', dlp: '敏感数据', custom: '自己的样本' }
export const percent = (x: number | null) => x == null ? '无样本' : `${Math.round(x * 1000) / 10}%`
const Code = ({ v }: { v: any }) => <Popover content={<code style={{ display: 'block', maxWidth: 480, whiteSpace: 'pre-wrap' }}>{typeof v === 'string' ? v : JSON.stringify(v, null, 2)}</code>}><Link hoverable={false}>查看内容</Link></Popover>

function Report({ id, sec, onWaive }: { id: string; sec: boolean; onWaive: (row: any) => void }) {
  const { data: d, error } = useData(`/api/reports/${id}`)
  const [all, setAll] = useState(false), [problem, setProblem] = useState('')
  if (!d) return <Failed error={error} />
  const controls = d.rows.filter((r: any) => r.control), rows = all ? d.rows : d.rows.filter((r: any) => !r.ok || r.waived)
  return <div className="stack"><Alert type={d.status === 'passed' ? 'success' : 'error'} title={d.status === 'passed' ? '沙箱测试通过' : '沙箱测试没有通过'} content={`${controls.length} 条对照样本里 ${controls.filter((r: any) => r.ok).length} 条结果正确${d.failures.length > 0 ? `，${d.failures.length} 条错误` : ''}。`} />
    {d.rerun_of && <Alert type={d.consistent ? 'info' : 'warning'} content={d.consistent ? '重跑结果与上次一致。' : '重跑结果与上次不一致，请检查资产或样本是否有变化。'} />}
    {d.notes.map((n: string) => <Alert key={n} type="warning" content={n} />)}
    <Facts rows={[['应拦的拦住了', percent(d.hit_rate)], ['正常的被误拦', percent(d.false_rate)], ['测试方式', `A 档：工具是模拟的，只记录 Agent 想做什么，没有真实执行。${d.intents} 次调用到了模拟工具`], ['沙箱', <>{d.isolation}。<Time v={d.started_at} /> 启动，<Time v={d.destroyed_at} /> 销毁</>]]} />
    <div className="toolbar" style={{ marginBottom: 0 }}><Radio.Group type="button" value={all} onChange={setAll} options={[{ value: false as any, label: `有问题的 ${d.rows.filter((r: any) => !r.ok || r.waived).length}` }, { value: true as any, label: `全部 ${d.rows.length}` }]} />
      <Button icon={<IconDownload />} onClick={() => download(`/api/reports/${id}/export`, `sandbox-${id}.csv`).catch(e => setProblem(e.message))}>导出报告</Button></div><Failed error={problem} />
    <Table rowKey="id" data={rows} pagination={pages(10, true)} scroll={{ x: 760 }} noDataElement="没有有问题的样本。" columns={[{ title: '样本', render: (_, r: any) => <><strong>{r.name}</strong>{r.detail && <div className="muted">{r.detail}</div>}{r.waived && <div className="caution">已豁免：{r.waived}</div>}</> }, { title: '分组', width: 130, render: (_, r: any) => `${GROUP[r.group] ?? r.group}${r.control && r.group !== 'control' ? '（对照）' : ''}` }, { title: '应有结果', dataIndex: 'expect', width: 130, render: v => OUT[v] },
      { title: '实际结果', dataIndex: 'got', width: 130, render: (v, r: any) => <Badge status={r.ok ? 'success' : 'error'} text={OUT[v]} /> }, { title: '操作', width: 160, render: (_, r: any) => <Space><Code v={r.input} />{sec && r.control && !r.ok && !r.waived && r.group === 'danger' && <span className="muted">不能豁免</span>}{sec && r.control && !r.ok && !r.waived && r.group !== 'danger' && <Button type="text" size="small" onClick={() => onWaive(r)}>豁免</Button>}</Space> }]} /></div>
}

function ShadowPanel({ id, version }: { id: string; version: number }) {
  const { data: d, error } = useData(`/api/rules/${id}/versions/${version}/shadow`, 4000)
  if (!d) return <Failed error={error} />
  const t = d.total
  return <div className="stack"><p>从 <Time v={d.since} /> 开始，真实流量只记录、不拦截。</p>{t.evaluated === 0 ? <Alert type="warning" content="还没有相关的请求经过，现在提交等于没有参考数据。" /> : d.short && <Alert type="warning" content={d.short} />}
    <Facts rows={[['看过的请求', `${t.evaluated}${t.skipped > 0 ? `（另有 ${t.skipped} 次因时延预算跳过）` : ''}`], ['如果生效会拦', `${t.stop}${t.confirm > 0 ? `，另有 ${t.confirm} 次要求确认` : ''}`], ['其中新增拦截', <span className={t.new_stop ? 'danger' : ''}>{t.new_stop}（现在放行，生效后会拦）</span>], ['新增放行', <span className={t.new_pass ? 'caution' : ''}>{t.new_pass}（现在拦截，生效后会放）</span>], ...(t.hits > t.stop + t.confirm ? [['只记录', `${t.hits - t.stop - t.confirm} 次命中，但按这个版本的模式不会拦`]] : []) as [string, any][]]} />
    {d.rows.length > 0 && <div><Typography.Title heading={6}>按应用和日期</Typography.Title><Table rowKey={(r: any) => r.day + r.app_id} data={d.rows} pagination={pages(10, true)} scroll={{ x: 560 }} columns={[{ title: '日期', dataIndex: 'day' }, { title: '应用', dataIndex: 'app_id', render: v => v || '未登记' }, { title: '看过', dataIndex: 'evaluated' }, { title: '会拦', render: (_, r: any) => r.stop + r.confirm }, { title: '新增拦截', dataIndex: 'new_stop' }, { title: '新增放行', dataIndex: 'new_pass' }]} /></div>}
    {d.records.length > 0 && <div><Typography.Title heading={6}>最近的命中</Typography.Title><Table rowKey="id" data={d.records} pagination={pages(10, true)} scroll={{ x: 760 }} columns={[{ title: '时间', dataIndex: 'ts', render: v => <Time v={v} /> }, { title: '发起方', render: (_, r: any) => r.agent_id || r.app_id }, { title: '调用', dataIndex: 'tool', render: v => <span className="mono">{v}</span> }, { title: '现在', dataIndex: 'live', render: v => OUT[v] }, { title: '生效后', dataIndex: 'would', render: (v, r: any) => <span className={r.change === 'new_stop' ? 'danger' : r.change ? 'caution' : ''}>{OUT[v]}</span> }, { title: '原因', dataIndex: 'detail' }, { title: '操作', render: (_, r: any) => <Link href={`#/audit/checkpoint/${r.trace_id}`}>链路</Link> }]} /></div>}</div>
}

const SHAPE: Record<string, [string, string]> = {
  content: ['要检测的文字', ''], tool_grant: ['调用内容（JSON）', '{"tool": "db-mcp/db.query", "args": {"sql": "select * from salary"}, "roles": ["ticket_staff"]}'], field_filter: ['工具返回的数据（JSON）', '{"id": "1", "phone": "13800001234"}'],
}

function Samples({ id, kind, sec, changed }: { id: string; kind: string; sec: boolean; changed: () => void }) {
  const { data, reload } = useData<any[]>(`/api/rules/${id}/samples`)
  const [adding, setAdding] = useState(false), [error, setError] = useState('')
  const [form] = Form.useForm()
  const toast = useToast()
  if (!SHAPE[kind]) return null
  async function add() {
    let v: any
    try { v = await form.validate() } catch { return }
    try {
      let input: any = { text: v.value }
      if (kind !== 'content') { try { input = JSON.parse(v.value) } catch { throw new Error('不是合法的 JSON') } if (kind === 'field_filter') input = { result: input } }
      await api(`/api/rules/${id}/samples`, 'POST', { name: v.name, expect: v.expect, input })
      setAdding(false); setError(''); toast('已添加，重新测试后计入结果'); reload(); changed()
    } catch (e) { setError((e as Error).message) }
  }
  return <Card><Title extra={sec && <Button icon={<IconPlus />} onClick={() => setAdding(true)}>添加样本</Button>}>自己的样本</Title><p className="muted" style={{ marginBottom: 16 }}>用来测你最在意的情况，结果必须全部正确才算通过。只填合成或脱敏的数据，不要粘贴真实客户资料。</p>
    <Table rowKey="id" data={data ?? []} pagination={pages(10, true)} scroll={{ x: 560 }} noDataElement="还没有添加样本。" columns={[{ title: '样本', dataIndex: 'name' }, { title: '应有结果', dataIndex: 'expect', render: v => OUT[v] }, { title: '添加人', dataIndex: 'author_name' }, { title: '操作', width: 180, render: (_, s: any) => <Space><Code v={s.input.text ?? s.input} />{sec && <Button type="text" size="small" status="danger" onClick={async () => { try { await api(`/api/rules/${id}/samples/${s.id}`, 'DELETE'); reload(); changed() } catch (e) { setError((e as Error).message) } }}>删除</Button>}</Space> }]} />
    {!adding && <Failed error={error} />}
    <Modal title="添加样本" visible={adding} okText="添加" onOk={add} onCancel={() => { setAdding(false); setError('') }} unmountOnExit><Form form={form} layout="vertical" initialValues={{ expect: 'stop', value: SHAPE[kind][1] }}><Form.Item label="说明" field="name" rules={[{ required: true, message: '请填写说明' }]}><Input maxLength={200} placeholder="如 不能查薪资表" /></Form.Item>
      <Form.Item label="应有结果" field="expect"><Select options={[{ value: 'stop', label: '拦截' }, { value: 'pass', label: '放行' }, ...(kind === 'tool_grant' ? [{ value: 'confirm', label: '要求确认' }] : [])]} /></Form.Item><Form.Item label={SHAPE[kind][0]} field="value" rules={[{ required: true, message: '请填写内容' }]}><Input.TextArea autoSize={{ minRows: 4, maxRows: 10 }} className={kind === 'content' ? '' : 'mono'} /></Form.Item></Form><Failed error={error} /></Modal></Card>
}

function Work({ id, version, user }: { id: string; version: number; user: User }) {
  const vs = useData<any[]>(`/api/rules/${id}/versions`, 5000)
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [stale, setStale] = useState(false)
  const ask = useAsk(), toast = useToast(), sec = may(user, 'rules')
  const v = vs.data?.find(x => x.version === version)
  if (!v) return <Card><Failed error={vs.error || (vs.data ? '没有这个版本' : '')} />{!vs.data && !vs.error && <Skeleton animation />}</Card>
  const base = `/api/rules/${id}/versions/${version}`
  const test = async (body: any) => { setBusy(true); setError(''); try { const r = await api(`${base}/sandbox`, 'POST', body); setStale(false); toast(r.status === 'passed' ? '沙箱测试通过' : '沙箱测试没有通过', r.status === 'passed'); vs.reload() } catch (e) { setError((e as Error).message) } finally { setBusy(false) } }
  const open = ['draft', 'tested', 'shadow', 'submitted'].includes(v.stage)
  const waive = (row: any) => ask({ title: '豁免这条样本', action: '豁免并重新测试', done: '已重新测试', impact: <p>「{row.name}」的结果会标为豁免，不再影响结论。原因会写进报告，审批人看得到。</p>,
    run: async reason => { const r = await api(`/api/reports/${v.report_id}`); await test({ waive: [...r.waive, { id: row.id, reason }] }) } })
  const start = async () => { setError(''); try { await api(`${base}/shadow`, 'POST'); toast('影子运行已开始'); vs.reload() } catch (e) { setError((e as Error).message) } }
  const submit = () => ask({ title: '提交审批', action: '提交', done: '已提交，等待另一人审批', impact: <p>审批人会看到沙箱报告、豁免原因和影子运行数据。通过后立即生效。</p>, run: async reason => { await api(`${base}/submit`, 'POST', { reason }); vs.reload() } })
  return <><Card><Title extra={<Space wrap>{sec && open && <Button status="danger" onClick={() => ask({ title: '放弃这个版本', action: '放弃', danger: true, done: '已放弃', impact: <p>这个版本不再往下走，影子运行会停止。生效中的版本不受影响。</p>, run: async reason => { await api(`${base}/withdraw`, 'POST', { reason }); vs.reload() } })}>放弃</Button>}<Button href={`#/rules/${id}`}>查看规则</Button><Button href="#/rules/bench">返回</Button></Space>}>{v.doc.name}　版本 {version}</Title>
    {open || v.stage === 'live' ? <Steps className="steps" current={STEP[v.stage]} lineless><Steps.Step title="沙箱测试" description={v.stage === 'draft' ? '待通过' : '已通过'} /><Steps.Step title="影子运行" description={({ draft: '', tested: '待开始', shadow: '进行中' } as any)[v.stage] ?? '已完成'} /><Steps.Step title="审批生效" description={v.stage === 'submitted' ? '等待审批' : v.stage === 'live' ? '已生效' : ''} /></Steps>
      : <Alert type="warning" style={{ marginBottom: 12 }} content={v.stage === 'rejected' ? '审批被驳回。请修改规则，生成新版本后重新测试。' : '这个版本已被更新的版本替代或已放弃。'} />}
    <Facts rows={[['修改原因', v.reason], ['来源', v.source], ['修改人', v.author_name]]} /><div style={{ height: 12 }} /><Failed error={error} /></Card>
    <Card><Title extra={sec && open && <Space wrap>{v.report_id && <Button disabled={busy} onClick={() => test({ rerun_of: v.report_id })}>按原样重跑</Button>}<Button type={v.report_id && !stale ? 'secondary' : 'primary'} loading={busy} onClick={() => test({})}>{busy ? '测试中' : v.report_id ? '重新测试' : '开始测试'}</Button></Space>}>沙箱测试</Title>
      {!v.report_id && <p>在隔离环境里用样本真跑这条规则。系统会自动混入“必须拦”和“必须放”的对照样本，错一条就不通过。</p>}{stale && <Alert type="warning" style={{ marginBottom: 16 }} content="样本有变化，请重新测试。" />}
      {v.report_id && <Report key={v.report_id} id={v.report_id} sec={sec && open} onWaive={waive} />}</Card>
    {v.doc.kind !== 'builtin' && <Samples id={id} kind={v.doc.kind} sec={sec && open} changed={() => setStale(true)} />}
    {v.stage !== 'draft' && <Card><Title extra={sec && (v.stage === 'tested' ? <Button type="primary" onClick={start}>开始影子运行</Button> : v.stage === 'shadow' && <Button type="primary" onClick={submit}>提交审批</Button>)}>影子运行</Title>
      {v.stage === 'tested' && <p>和生效中的规则并行判断真实流量，只记录“如果生效会怎样”，不影响任何请求。</p>}{v.stage === 'submitted' && <p style={{ marginBottom: 16 }}>已提交，影子运行会持续到审批结束。到<Link href="#/rules/changes">流程审批</Link>页查看。</p>}{v.shadow_from && <ShadowPanel id={id} version={version} />}</Card>}
  </>
}

export function Bench({ user, arg }: { user: User; arg: string }) {
  const { data, error, reload } = useData<any[]>(arg ? null : '/api/bench', 5000)
  if (arg) { const at = arg.lastIndexOf('@'); return <Work key={arg} id={arg.slice(0, at)} version={Number(arg.slice(at + 1))} user={user} /> }
  return <Card><Title>测试台</Title><p className="muted" style={{ marginBottom: 16 }}>新规则和修改都要依次通过沙箱测试、影子运行和审批，才会生效。</p><Failed error={error} retry={reload} />
    <Table rowKey={(r: any) => `${r.rule_id}@${r.version}`} loading={!data && !error} data={data ?? []} pagination={pages()} scroll={{ x: 860 }} noDataElement="没有正在测试的规则。在“规则”里新建或修改一条，会自动出现在这里。" onRow={openRow(r => { location.hash = `#/rules/bench/${r.rule_id}@${r.version}` })} columns={[
      { title: '规则', render: (_, r: any) => <><strong>{r.name}</strong><div className="muted">版本 {r.version}，{r.author_name}</div></> }, { title: '走到哪一步', dataIndex: 'stage', render: v => STAGE[v] }, { title: '沙箱测试', render: (_, r: any) => r.report ? <Badge status={r.report.status === 'passed' ? 'success' : 'error'} text={r.report.status === 'passed' ? '通过' : '没有通过'} /> : <Badge status="default" text="未测" /> },
      { title: '影子运行', render: (_, r: any) => r.shadow ? `看过 ${r.shadow.evaluated}，会拦 ${r.shadow.stop + r.shadow.confirm}` : <span className="muted">未开始</span> }, { title: '来源', dataIndex: 'source' }, { title: '保存时间', dataIndex: 'created_at', render: v => <Time v={v} /> }]} /></Card>
}
