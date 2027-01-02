import { Alert, Button, Card, Grid, Link, Modal, Form, Skeleton, Space, Table, Tag, Typography } from '@arco-design/web-react'
import { useState } from 'react'
import { type User, api, may, useData } from '../api'
import { Facts, Failed, Mode, Panel, Reason, Title, pages, useToast } from '../ui'

/** 场景模板：先看会改什么，再提交审批。 */
export function Templates({ user }: { user: User }) {
  const { data: d, error, reload } = useData<any>('/api/templates', 15000), [pick, setPick] = useState<any>(null), [diff, setDiff] = useState<any>(null), [failed, setFailed] = useState(''), [busy, setBusy] = useState(false), [see, setSee] = useState(''), [form] = Form.useForm(), toast = useToast(), edit = may(user, 'rules')
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation text={{ rows: 6 }} />}</Card>
  const t = (id: string) => d.templates.find((x: any) => x.id === id), name = (id: string) => t(id)?.name ?? id, shown = t(see)
  async function open(app: any, id: string) { setPick({ app, id }); setDiff(null); setFailed(''); try { setDiff(await api('/api/templates/preview', 'POST', { app_id: app.id, template: id })) } catch (e) { setFailed((e as Error).message) } }
  async function save() {
    let v: any
    try { v = await form.validate() } catch { return }
    setBusy(true); setFailed('')
    try { await api('/api/templates/apply', 'POST', { app_id: pick.app.id, template: pick.id, reason: v.reason }); toast('已提交审批，通过后生效'); setPick(null); reload() } catch (e) { setFailed((e as Error).message) } finally { setBusy(false) }
  }
  const same = diff && !diff.rules.length && !diff.fields.length
  return <><Failed error={error} retry={reload} /><Card><Title>场景模板</Title><p className="muted" style={{ marginBottom: 16 }}>按应用类型一次配好各检查点的模式。只影响选中的应用，规则内容不变；还在“只观察”阶段时，套了模板也不会拦。</p>
    <Grid.Row gutter={[16, 16]}>{d.templates.map((x: any) => <Grid.Col key={x.id} xs={24} md={12} xl={6}><div className="tile"><Typography.Title heading={6}>{x.name}</Typography.Title><p className="muted">{x.about}</p><Button type="text" size="small" onClick={() => setSee(x.id)}>看看内容</Button></div></Grid.Col>)}</Grid.Row></Card>
    <Card><Title>各应用接入到哪一步了</Title><Table rowKey="id" data={d.apps} pagination={pages()} scroll={{ x: 860 }} noDataElement={<>还没有应用。<Link href="#/assets/apps">去登记</Link></>} columns={[{ title: '应用', render: (_, a: any) => <><strong>{a.id}</strong> {a.name}</> },
      { title: '接入步骤', render: (_, a: any) => { const todo = a.steps.filter((s: any) => !s.ok); return todo.length ? <><span>{a.steps.length - todo.length}/{a.steps.length}</span><div className="muted">还差：{todo.map((s: any) => s.text).join('、')}</div></> : '全部完成' } },
      { title: '用的模板', width: 170, render: (_, a: any) => a.waiting ? <Tag size="small" color="orange">等审批</Tag> : a.used ? <>{name(a.used.template)}<div className="muted">{a.used.by} 提交，{a.used.approved_by} 批准</div></> : <span className="muted">没有套用</span> },
      ...(edit ? [{ title: '操作', width: 150, render: (_: any, a: any) => <Button type="text" size="small" disabled={a.waiting} onClick={() => open(a, a.type && t(a.type) ? a.type : 'internal')}>{a.used ? '重新套用' : '套用模板'}</Button> }] : [])]} /></Card>
    <Panel open={!!shown} title={shown?.name} onClose={() => setSee('')}>{shown && <div className="stack"><p>{shown.about}</p><Facts rows={shown.fields} /><Table rowKey="name" size="small" pagination={false} data={shown.rules} columns={[{ title: '规则', dataIndex: 'name' }, { title: '模式', width: 100, render: (_, r: any) => <Mode v={r.mode} /> }]} /></div>}</Panel>
    <Modal visible={!!pick} title={pick && `给 ${pick.app.id} 套用模板`} onCancel={() => setPick(null)} okText="提交审批" confirmLoading={busy} okButtonProps={{ disabled: !diff || same }} onOk={save} style={{ width: 680, maxWidth: '94vw' }}>{pick && <div className="stack"><Space wrap>{d.templates.map((x: any) => <Button key={x.id} size="small" type={pick.id === x.id ? 'primary' : 'secondary'} onClick={() => open(pick.app, x.id)}>{x.name}</Button>)}</Space>
      {same && <Alert type="success" content="已经和这张模板一样，不用改。" />}{diff && !same && <><Table rowKey="id" size="small" pagination={false} data={diff.rules} noDataElement="规则的模式不变" columns={[{ title: '规则', dataIndex: 'name' }, { title: '现在', width: 90, render: (_, r: any) => <Mode v={r.from} /> }, { title: '改成', width: 90, render: (_, r: any) => <Mode v={r.to} /> }]} />{diff.fields.map((f: any) => <p key={f.id}>{f.name}：{f.from} 改成 {f.to}</p>)}<Form form={form} layout="vertical"><Reason /></Form></>}</div>}<Failed error={failed} /></Modal></>
}
