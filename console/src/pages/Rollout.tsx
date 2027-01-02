import { Alert, Button, Card, Checkbox, Collapse, Form, Link, List, Modal, Select, Skeleton, Space, Statistic, Steps, Table, Tag } from '@arco-design/web-react'
import { useState } from 'react'
import { type User, api, may, useData } from '../api'
import { Failed, Reason, Time, Title, pages, useAsk, useToast } from '../ui'

const ABOUT: Record<string, string> = { observe: '所有规则只记录，不拦任何请求', pilot: '只对选中的几个应用拦截，其他应用仍只记录', expand: '分批把更多应用加进来，每加一批看误拦和时延', enforce: '全部应用按规则自己的模式处理' }
const percent = (n: number, d: number) => d ? `${(n / d * 100).toFixed(2)}%` : '没有数据'

function Advance({ data, onClose, onDone }: { data: any; onClose: () => void; onDone: () => void }) {
  const [form] = Form.useForm(), [error, setError] = useState(''), [busy, setBusy] = useState(false)
  const order = Object.keys(data.stages), next = order[order.indexOf(data.stage) + 1], short = data.conditions.filter((c: any) => !c.ok)
  const [to, setTo] = useState(next), toast = useToast()
  async function submit() {
    let v: any
    try { v = await form.validate() } catch { return }
    setBusy(true); setError('')
    try { await api('/api/rollout/advance', 'POST', { to, apps: v.apps ?? [], force: !!v.force, reason: v.reason }); toast('已提交审批，通过后几秒内生效'); onDone(); onClose() } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }
  return <Modal visible title={`走到“${data.stages[to]}”`} okText="提交审批" confirmLoading={busy} onOk={submit} onCancel={onClose}>
    <Failed error={error} /><p style={{ marginBottom: 16 }}>{ABOUT[to]}。</p>
    <Form form={form} layout="vertical" initialValues={{ apps: data.apps }}>
      {data.stage === 'expand' && <Form.Item label="这次要做什么"><Select value={to} onChange={setTo} options={[{ value: 'enforce', label: '开启拦截（全部应用）' }, { value: 'expand', label: '只增减名单里的应用' }]} /></Form.Item>}
      {to !== 'enforce' && <Form.Item label="对哪些应用拦截" field="apps" rules={[{ required: true, message: '至少选一个应用' }]}><Select mode="multiple" placeholder="选择应用" options={data.coverage.map((a: any) => ({ value: a.id, label: `${a.id} ${a.name}${a.covered ? '' : '（没有流量）'}` }))} /></Form.Item>}
      {short.length > 0 && <><Alert type="warning" style={{ marginBottom: 12 }} content={<>还差 {short.length} 项：{short.map((c: any) => `${c.text}（${c.now}）`).join('；')}</>} />
        <Form.Item field="force" triggerPropName="checked" rules={[{ validator: (v, cb) => cb(v ? undefined : '条件没满足，要继续请勾选') }]}><Checkbox>仍然提交，这些会写在审批单上</Checkbox></Form.Item></>}
      <Reason /></Form></Modal>
}

export function Rollout({ user }: { user: User }) {
  const { data, error, reload } = useData<any>('/api/rollout', 15000), [going, setGoing] = useState(false)
  const ask = useAsk(), edit = may(user, 'rollout'), back = may(user, 'rollback')
  if (!data) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 8 }} />}</Card>
  const order = Object.keys(data.stages), now = order.indexOf(data.stage), ok = data.conditions.filter((c: any) => c.ok).length, r = data.risk, covered = data.coverage.filter((a: any) => a.covered).length
  const retreat = (to: string) => ask({ title: `退回“${data.stages[to]}”`, action: '立即退回', danger: true, done: '已退回，几秒内在网关生效', impact: <p>{ABOUT[to]}。不需要审批，操作会留痕。规则本身不变，再往前走时照原样恢复。</p>, run: async reason => { await api('/api/rollout/rollback', 'POST', { to, reason }); reload() } })
  const tell = (n: any) => ask({ title: n.done ? '改为未完成' : '登记为已完成', action: '保存', done: '已保存', impact: <p>{n.text}</p>, run: async reason => { await api('/api/rollout/notice', 'POST', { layer: n.id, done: !n.done, reason }); reload() } })
  return <><Failed error={error} retry={reload} />
    <Card><Title extra={<Space>{back && now > 0 && <Button status="danger" onClick={() => retreat('observe')}>退回只观察</Button>}{back && now > 1 && data.stage !== 'observe' && data.log.length > 0 && <Button onClick={() => retreat(order[now - 1])}>退回上一步</Button>}{edit && now < 3 && <Button type="primary" disabled={!!data.pending} onClick={() => setGoing(true)}>{now === 2 ? '扩大或开启拦截' : '进入下一阶段'}</Button>}</Space>}>上线进度</Title>
      <Steps current={now + 1} style={{ margin: '8px 0 20px' }}>{order.map(k => <Steps.Step key={k} title={data.stages[k]} description={ABOUT[k]} />)}</Steps>
      {data.pending && <Alert type="info" style={{ marginBottom: 12 }} content={<>{data.pending.by} 提交了“{data.stages[data.pending.to]}”，等流程审批。<Link href="#/rules/changes">去查看</Link></>} />}
      {data.since && <p className="muted">从 <Time v={data.since} /> 开始处于这个阶段。{data.apps.length > 0 && `正在拦截的应用：${data.apps.join('、')}`}</p>}
      {data.capped.length > 0 && <Alert type="warning" style={{ marginTop: 12 }} content={`有 ${data.capped.length} 条规则设成了阻断，但现在这个阶段${data.stage === 'observe' ? '不会拦' : '只对名单里的应用拦'}。`} />}
      {data.conditions.length > 0 && <List style={{ marginTop: 16 }} size="small" header={`离开这个阶段的条件：满足 ${ok}/${data.conditions.length}`} dataSource={data.conditions} render={(c: any) => <List.Item key={c.text} extra={<span className="muted">{c.now}</span>}><Tag size="small" color={c.ok ? 'green' : 'orange'} style={{ marginRight: 8 }}>{c.ok ? '已满足' : '还没有'}</Tag>{c.text}</List.Item>} />}</Card>
    <Card><Title extra={<span className="muted">近 7 天</span>}>风险和影响</Title>
      <div className="stats"><Statistic title="检查过的请求" value={r.calls} groupSeparator /><Statistic title="拦截" value={percent(r.blocked, r.calls)} /><Statistic title="没检测到就处理了" value={percent(r.unchecked, r.calls)} /><Statistic title="检查多花的时间" value={r.latency_p50 == null ? '没有数据' : `${r.latency_p50} 毫秒`} extra={r.latency_p95 == null ? '' : `95% 在 ${r.latency_p95} 毫秒以内`} /><Statistic title="误拦申诉" value={r.appeals} extra={`${r.appeals_open} 条没处理完，${r.appeals_right} 条确认误拦`} /></div>
      <Table style={{ marginTop: 16 }} size="small" rowKey="day" data={r.days} pagination={false} noDataElement="还没有流量。" columns={[{ title: '日期', dataIndex: 'day' }, { title: '检查', dataIndex: 'calls' }, { title: '拦截', dataIndex: 'blocked' }, { title: '没检测到', dataIndex: 'unchecked' }]} /></Card>
    <Card><Title extra={<span className="muted">{covered}/{data.coverage.length} 个应用的流量经过网关</span>}>监控了谁</Title>
      {data.unowned > 0 && <Alert type="warning" style={{ marginBottom: 12 }} content={<>有 {data.unowned} 个应用没有负责人。<Link href="#/assets/apps">去补上</Link></>} />}
      <Table rowKey="id" data={data.coverage} pagination={pages(10, true)} scroll={{ x: 720 }} columns={[{ title: '应用', render: (_, a: any) => <>{a.id} {a.name}</> }, { title: '负责人', dataIndex: 'owner', render: v => v || <span className="caution">没有</span> }, { title: '7 天请求', dataIndex: 'calls' }, { title: '状态', render: (_, a: any) => a.covered ? <Tag size="small" color={a.live ? 'red' : 'arcoblue'}>{a.live ? '按规则拦截' : '只记录'}</Tag> : <span className="caution">{a.why}</span> }]} /></Card>
    <Card><Title>我们拿了哪些权限</Title><Table rowKey="name" data={data.powers} pagination={false} scroll={{ x: 760 }} columns={[{ title: '权限', dataIndex: 'name' }, { title: '为什么要', dataIndex: 'why' }, { title: '能看到', dataIndex: 'sees' }, { title: '看不到', dataIndex: 'hidden' }]} /></Card>
    <Card><Title>告知员工</Title><List size="small" dataSource={data.notices} render={(n: any) => <List.Item key={n.id} extra={edit && <Button size="small" onClick={() => tell(n)}>{n.done ? '改为未完成' : '登记为已完成'}</Button>}><Tag size="small" color={n.done ? 'green' : 'orange'} style={{ marginRight: 8 }}>{n.done ? '已完成' : '还没有'}</Tag>{n.text}{n.by && <p className="muted">{n.by}，<Time v={n.at} />：{n.note}</p>}</List.Item>} /></Card>
    <Card><Title extra={may(user, 'adminlog', 'view') && <Link href="#/audit/admin">全部记录</Link>}>我们做了什么</Title>
      <Table rowKey="id" data={data.did} pagination={pages(8, true)} scroll={{ x: 720 }} columns={[{ title: '时间', width: 150, render: (_, x: any) => <Time v={x.ts} /> }, { title: '操作人', dataIndex: 'user_name', width: 100 }, { title: '做了什么', dataIndex: 'detail' }, { title: '审批单', dataIndex: 'change_id', width: 130, render: v => <span className="mono">{v}</span> }]} />
      {data.log.length > 0 && <Collapse bordered={false}><Collapse.Item name="log" header="阶段变更记录">{data.log.map((x: any, i: number) => <p key={i}><Time v={x.at} />　{data.stages[x.stage]}　<span className="muted">{x.by}，{x.how}：{x.reason}</span></p>)}</Collapse.Item></Collapse>}</Card>
    {going && <Advance data={data} onClose={() => setGoing(false)} onDone={reload} />}</>
}
