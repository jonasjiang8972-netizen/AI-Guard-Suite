import { Alert, Button, Card, Space, Table } from '@arco-design/web-react'
import { IconDownload, IconSafe } from '@arco-design/web-react/icon'
import { useEffect, useState } from 'react'
import { type User, api, download, may, useData } from '../api'
import { Original } from './Access'
import { CHECKPOINTS, DECISION, EFFECT, Effect, Failed, Mode, PATHS, Panel, Search, type SearchField, Time, Title, Trace, openRow, useToast } from '../ui'

const FIELDS: SearchField[] = [['user_id', '用户编号'], ['agent_id', 'Agent'], ['app_id', '应用'], ['server', 'MCP 服务'], ['tool', '工具'], ['trace_id', '链路编号'],
  ['checkpoint', '检查点', Object.fromEntries(CHECKPOINTS.map(([c, l]) => [c, `${c} ${l}`]))], ['decision', '判定', DECISION], ['effect', '实际结果', EFFECT], ['time', '时间', 'range']]
const IDENTITY: Record<string, string> = { 'console.login': '登录控制台', 'console.logout': '退出控制台', 'signing.new': '生成签名密钥', 'signing.drop': '撤下签名密钥', 'signing.replace': '更换签名密钥', 'app.review': '确认应用改动', notice: '提醒', 'credential.log': '凭据状态', 'credential.save': '凭据登记信息', 'secret.handle': '明文密钥处置', 'user.disabled': '员工账号禁用', 'user.enabled': '员工账号恢复',
  push: '推送', result: '审批结果', escalate: '超时升级', timeout: '超时驳回', degrade: '降级', skip: '跳过', bind: '绑定 IM 账号', unbind: '解除绑定', 'channel.down': '通道中断', 'channel.up': '通道恢复', 'callback.rejected': '回调被丢弃', 'callback.duplicate': '重复点击', 'callback.ignored': '点击没有处理',
  request: '发起授权', confirm: '确认', reject: '驳回', view: '查看原文', revoke: '提前收回', expire: '到期失效', 'perm.request': '提出权限变更', 'perm.reject': '驳回权限变更', 'tenant.save': '租户', 'tenant.status': '停用或恢复租户', 'audit.archive': '审计归档', 'access.assign': '分配角色', 'access.unassign': '收回角色', 'access.perms': '调整权限分派', 'access.commercial': '商用设置', 'masking.save': '脱敏项', 'domain.save': '资源域', 'domain.delete': '删除资源域' }
const TITLE: Record<string, string> = { checkpoint: '检查点记录', confirmation: '操作确认', identity: '身份与凭据', approval: '流程审批记录', unmask: '双人授权', admin: '管理员操作' }

export function Audit({ user, arg }: { user: User; arg: string }) {
  const [first, second] = arg.split('/'), tab = TITLE[first] && (first === 'unmask' ? may(user, 'unmask', 'view') : !['admin', 'confirmation'].includes(first) || may(user, 'adminlog', 'view')) ? first : 'checkpoint'
  const plain = ['admin', 'identity', 'approval', 'unmask'].includes(tab)
  const open = TITLE[first] ? second ?? '' : first
  const [query, setQuery] = useState(''), [page, setPage] = useState(1), [size, setSize] = useState(20), [anchor, setAnchor] = useState(0)
  const [error, setError] = useState(''), [chain, setChain] = useState<any>(null), [busy, setBusy] = useState(false)
  const toast = useToast()
  // 打开管理员操作记录，就算看过超管的变更了
  useEffect(() => { if (tab === 'admin') api('/api/audit/seen', 'POST').catch(() => {}) }, [tab])
  // 翻页时固定在翻页那一刻的最新一条，新记录进来不会让后面几页错位
  const list = useData(`/api/events?event_type=${tab}&limit=${size}${page > 1 ? `&before=${anchor}&offset=${(page - 1) * size}` : ''}${query}`, page > 1 ? 0 : 5000)
  const trace = useData<any[]>(open ? `/api/traces/${open}` : null)
  const items: any[] = list.data?.items ?? []
  const search = (v: any) => {
    const q = new URLSearchParams()
    for (const [k, x] of Object.entries(v)) if (k === 'time' && Array.isArray(x)) ['start', 'end'].forEach((n, i) => q.set(n, new Date(String(x[i]).replace(' ', 'T')).toISOString())); else if (x && String(x).trim()) q.set(k, String(x).trim())
    setPage(1); setQuery(q.size ? `&${q}` : '')
  }
  const verify = async () => { setError(''); setBusy(true); try { let r = await api('/api/audit/verify'); while (r.running) { setChain(r); await new Promise(f => setTimeout(f, 3000)); r = await api('/api/audit/verify?start=false') } setChain(r) } catch (e) { setError((e as Error).message) } finally { setBusy(false) } }
  const calls = [{ title: '时间', dataIndex: 'ts', width: 140, render: (v: string) => <Time v={v} /> }, { title: '检查点', dataIndex: 'checkpoint', width: 80 },
    { title: '发起方', render: (_: any, e: any) => <>{e.user_name || e.agent_id || e.app_id || '身份不明'}<div className="muted">{[PATHS[e.identity_path], e.user_name && e.agent_id && `经 ${e.agent_id}`].filter(Boolean).join('，')}</div></> },
    { title: '调用', render: (_: any, e: any) => <span className="mono">{e.tool ? `${e.server}/${e.tool}` : e.server || e.model}</span> }, { title: '判定', dataIndex: 'decision', width: 80, render: (v: string) => DECISION[v] }, { title: '实际结果', dataIndex: 'effect', width: 150, render: (v: string) => <Effect v={v} /> },
    { title: '规则', render: (_: any, e: any) => <>{e.rule_name} <Mode v={e.hits?.length ? e.mode : undefined} /></> }]
  const admin = [{ title: '时间', dataIndex: 'ts', width: 140, render: (v: string) => <Time v={v} /> }, { title: '操作人', dataIndex: 'user_name', width: 100 }, { title: '操作', dataIndex: 'action', width: 170, render: (v: string) => IDENTITY[v] ?? <span className="mono">{v}</span> }, { title: '对象', dataIndex: 'target', width: 200, render: (v: string) => <span className="mono">{v}</span> }, { title: '说明', dataIndex: 'detail' }]
  return <Card><Title>{TITLE[tab]}</Title>{tab === 'checkpoint' && <Search fields={FIELDS} onSearch={search} />}
    <div className="toolbar"><Space>{may(user, 'export') && <Button icon={<IconSafe />} loading={busy} onClick={verify}>校验完整性</Button>}</Space>
      {may(user, 'export') && !plain && <Button icon={<IconDownload />} onClick={() => download(`/api/events.csv?${query.slice(1)}`, 'audit.csv').then(() => toast('已导出，内容已脱敏')).catch(e => setError(e.message))}>导出</Button>}</div>
    {chain && <Alert closable onClose={() => setChain(null)} style={{ marginBottom: 16 }} type={chain.running ? 'info' : chain.ok ? 'success' : 'error'} content={chain.running ? `正在后台校验，已完成 ${chain.checked.toLocaleString()} 条。可以离开这一页，结果会保留。` : chain.ok ? (chain.since ? `完整，共 ${chain.checked.toLocaleString()} 条。这次校验了新写的 ${chain.fresh.toLocaleString()} 条，重查了以前的 ${chain.again.toLocaleString()} 条；其余的最早在 ${new Date(chain.since).toLocaleDateString('zh-CN')} 校验过。` : `完整，${chain.checked.toLocaleString()} 条记录没有被改动或删除。`) : `第 ${chain.broken_at} 条附近的记录被改动或删除过，请立即保全数据库并排查。`} />}
    <Failed error={error || list.error} retry={list.reload} />
    <Table rowKey="seq" loading={!list.data && !list.error} data={items} columns={plain ? admin : calls} scroll={{ x: 900 }} noDataElement={query ? '没有符合条件的记录，试试放宽条件。' : tab === 'checkpoint' ? '还没有调用经过网关。应用接入后，每次调用都会出现在这里。' : '没有记录。'}
      onRow={plain ? undefined : openRow(e => { location.hash = `#/audit/${tab}/${e.trace_id}` })}
      pagination={{ current: page, pageSize: size, total: list.data?.total ?? 0, showTotal: n => list.data?.more ? `只显示最近 ${n.toLocaleString()} 条，请缩小条件` : `共 ${n} 条`, sizeCanChange: true, sizeOptions: [20, 50, 100], onChange: (p, n) => { if (page === 1 && list.data) setAnchor(list.data.before); setPage(n === size ? p : 1); setSize(n) } }} />
    <Panel title="完整链路" open={!!open} onClose={() => { location.hash = `#/audit/${tab}` }}><p className="mono muted" style={{ marginBottom: 16 }}>{open}</p><Failed error={trace.error} />{trace.data && <Trace rows={trace.data} extra={e => e.has_original && <Original e={e} user={user} />} />}</Panel></Card>
}
