import { Alert, Badge, Button, Card, Empty, Input, Select, Skeleton, Table, Form } from '@arco-design/web-react'
import { IconPlus } from '@arco-design/web-react/icon'
import { useState } from 'react'
import { type User, api, may, useData } from '../api'
import { Failed, Reason, Time, Title, useAsk } from '../ui'
import { Dialog, need } from './Access'

/** 集团汇总：只有各租户的数字，明细和策略要到租户自己的控制台里看。 */
export function Group({ user }: { user: User }) {
  const { data: d, error, reload } = useData('/api/group', 15000), [edit, setEdit] = useState<any>(null), ask = useAsk(), boss = may(user, 'group')
  if (!d) return <Card><Failed error={error} retry={reload} />{!error && <Skeleton animation />}</Card>
  const broken = d.tenants.filter((t: any) => t.chain && !t.chain.ok)
  return <Card><Title extra={boss && <Button type="primary" icon={<IconPlus />} onClick={() => setEdit({})}>新建租户</Button>}>各租户情况</Title><Failed error={error} retry={reload} />
    <p className="muted" style={{ marginBottom: 16 }}>每个子公司一个租户，规则、资产、审计和人员都分开存放。这里只有近 7 天的汇总数字，看不到明细，也不能改子公司的策略。</p>
    {broken.length > 0 && <Alert type="error" style={{ marginBottom: 16 }} content={`${broken.map((t: any) => t.name).join('、')}的审计记录校验没有通过，请联系该租户的审计管理员。`} />}
    <Table rowKey="id" data={d.tenants} pagination={false} scroll={{ x: 1040 }} noDataElement={<Empty description="还没有租户" />} columns={[
      { title: '租户', render: (_, t: any) => <><strong>{t.name}</strong><div className="mono muted">{t.id}</div></> },
      { title: '状态', width: 120, render: (_, t: any) => <Badge status={t.status === 'suspended' ? 'default' : t.ready ? 'success' : 'warning'} text={t.status === 'suspended' ? '已停用' : t.ready ? '运行中' : '等待准备'} /> },
      { title: '调用', dataIndex: 'calls', width: 90 }, { title: '拦截', dataIndex: 'blocked', width: 80 },
      { title: '未处理告警', width: 120, render: (_, t: any) => t.ready && <>{t.open_alerts}{t.high_alerts > 0 && <div className="caution">高风险 {t.high_alerts}</div>}</> },
      { title: '资产', width: 190, render: (_, t: any) => t.ready && <span>{t.apps} 个应用，{t.agents} 个 Agent，{t.servers} 个服务</span> },
      { title: '管理员操作', dataIndex: 'admin_changes', width: 110, render: v => v !== undefined && `${v} 次` },
      { title: '审计校验', width: 140, render: (_, t: any) => !t.ready ? '' : t.chain ? <>{t.chain.ok ? '完整' : <span className="caution">没有通过</span>}<div className="muted"><Time v={t.chain.finished_at} /></div></> : <span className="muted">还没有校验过</span> },
      ...(boss ? [{ title: '操作', width: 120, render: (_: any, t: any) => t.id !== 'main' && <><Button type="text" size="small" onClick={() => setEdit(t)}>修改</Button>{t.status === 'suspended'
        ? <Button type="text" size="small" onClick={() => ask({ title: `恢复 ${t.name}`, action: '恢复', done: '已恢复，几秒内生效', impact: <p>{t.name}的应用和 Agent 可以继续经过网关调用。</p>, run: async reason => { await api(`/api/group/tenants/${t.id}/resume`, 'POST', { reason }); reload() } })}>恢复</Button>
        : <Button type="text" size="small" status="danger" onClick={() => ask({ title: `停用 ${t.name}`, action: '停用', danger: true, done: '已停用，几秒内生效', impact: <p>{t.name}的模型调用和工具调用会全部被网关拒绝，业务会中断。数据保留，控制台仍可以登录查看。</p>, run: async reason => { await api(`/api/group/tenants/${t.id}/suspend`, 'POST', { reason }); reload() } })}>停用</Button>}</> }] : [])]} />
    {d.tenants.some((t: any) => !t.ready) && <p className="muted" style={{ marginTop: 12 }}>“等待准备”表示数据库里还没有这个租户的表。请运维执行一次数据库迁移（python -m aigs.control.migrate），完成后自动启用。</p>}
    {edit && <Dialog title={edit.id ? `修改 ${edit.name}` : '新建租户'} ok="提交" done="已提交，等另一位受限超级管理员或审计管理员确认" onClose={() => setEdit(null)} init={{ id: edit.id, name: edit.name, issuers: edit.issuers ?? [] }}
      save={async v => { await api('/api/group/tenants', 'POST', { ...v, id: edit.id ?? v.id, issuers: v.issuers ?? [] }); reload() }}>
      {!edit.id && <Form.Item label="编号" field="id" extra="写在这个租户的全部地址里（/t/编号/），以后不能改" rules={[{ required: true, message: '请填写编号' }, { match: /^(?=.{2,23}$)[a-z][a-z0-9]*(-[a-z0-9]+)*$/, message: '2 至 23 位，小写字母开头，可以有数字和单个横线' }]}><Input placeholder="如 east" /></Form.Item>}
      <Form.Item label="名称" field="name" rules={need('请填写名称')}><Input placeholder="如 华东制造子公司" /></Form.Item>
      <Form.Item label="它自己的身份系统" field="issuers" extra={d.issuers.length ? '不选就用集团的身份系统，靠令牌里的租户字段区分' : '部署配置里只有集团的身份系统。员工靠令牌里的租户字段区分'}><Select mode="multiple" disabled={!d.issuers.length} options={d.issuers} /></Form.Item>
      {!edit.id && <><Form.Item label="第一位受限超级管理员" field="superadmin" extra="他在身份系统里的编号。之后的角色由他分配" rules={need('请填写')}><Input className="mono" /></Form.Item>
        <Form.Item label="第一位审计管理员" field="auditor" extra="不能和上面是同一个人。他负责确认角色分配" rules={need('请填写')}><Input className="mono" /></Form.Item></>}<Reason /></Dialog>}</Card>
}
