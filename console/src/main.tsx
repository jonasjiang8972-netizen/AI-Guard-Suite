import '@arco-design/web-react/es/_util/react-19-adapter'
import '@arco-design/web-react/dist/css/arco.min.css'
import { Alert, Avatar, Badge, Breadcrumb, Button, ConfigProvider, Dropdown, Form, Input, Layout, Link, Menu, Select, Tag, Tooltip } from '@arco-design/web-react'
import { IconArrowRise, IconCheckCircle, IconDashboard, IconFile, IconIdcard, IconLock, IconMindMapping, IconMenuFold, IconMenuUnfold, IconMoonFill, IconNotification, IconPoweroff, IconSend, IconSettings, IconStorage, IconSunFill } from '@arco-design/web-react/icon'
import zhCN from '@arco-design/web-react/es/locale/zh-CN'
import { type ComponentType, type ReactNode, StrictMode, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Denied, TENANT, type User, api, home, may, signIn, useData } from './api'
import { Access } from './pages/Access'
import { Alerts } from './pages/Alerts'
import { Appeals } from './pages/Appeals'
import { Assets } from './pages/Assets'
import { Audit } from './pages/Audit'
import { Dlp } from './pages/Dlp'
import { Analysis, Effectiveness } from './pages/Effectiveness'
import { Group } from './pages/Group'
import { Incidents } from './pages/Incidents'
import { Mine } from './pages/Mine'
import { Languages, Partners } from './pages/Outside'
import { Overview } from './pages/Overview'
import { Redteam } from './pages/Redteam'
import { Claims, Risk } from './pages/Risk'
import { Rollout } from './pages/Rollout'
import { Rules } from './pages/Rules'
import { Settings } from './pages/Settings'
import { Templates } from './pages/Templates'
import { VendorSelf, Vendors } from './pages/Vendor'
import { Failed, Providers } from './ui'
import './style.css'

// 每个菜单对应功能清单里的一项或几项，有其中一项的查看权就显示
type Page = { id: string; label: string; icon: ReactNode; fns: string[]; view: ComponentType<{ user: User; arg: string }>; children?: [string, string, string[]][] }
// 一级导航按前端 PRD §3；还没开发的页面不显示
const PAGES: Page[] = [
  { id: 'overview', label: '总览', icon: <IconDashboard />, fns: ['overview'], view: Overview },
  { id: 'assets', label: '资产', icon: <IconStorage />, fns: ['assets', 'servers', 'identity', 'claims', 'partners'], view: p => p.arg === 'partners' ? <Partners {...p} /> : p.arg === 'risk' ? <Risk {...p} /> : p.arg === 'claims' ? <Claims {...p} /> : <Assets {...p} />, children: [['apps', '应用', ['assets']], ['agents', 'Agent', ['assets']], ['servers', 'MCP 服务', ['servers']], ['partners', '外部方', ['partners']], ['discovered', '待登记', ['assets']], ['claims', '待认领', ['claims']], ['risk', 'Agent 风险', ['assets']], ['identity', '身份与令牌', ['identity']]] },
  { id: 'alerts', label: '事件', icon: <IconNotification />, fns: ['alerts', 'appeals'], view: p => p.arg.startsWith('incidents') ? <Incidents {...p} /> : p.arg === 'appeals' ? <Appeals {...p} /> : <Alerts {...p} />, children: [['list', '告警', ['alerts']], ['incidents', '事件中心', ['alerts']], ['appeals', '误拦申诉', ['appeals']]] },
  { id: 'rules', label: '策略', icon: <IconLock />, fns: ['rules', 'dlp', 'redteam'], view: p => p.arg === 'templates' ? <Templates {...p} /> : p.arg === 'dlp' ? <Dlp {...p} /> : p.arg === 'redteam' ? <Redteam {...p} /> : <Rules {...p} />, children: [['list', '规则', ['rules']], ['templates', '场景模板', ['rules']], ['dlp', 'DLP', ['dlp']], ['bench', '测试台', ['rules']], ['redteam', '红队与复测', ['redteam']], ['changes', '流程审批', ['rules']]] },
  { id: 'rollout', label: '上线', icon: <IconSend />, fns: ['rollout'], view: Rollout },
  { id: 'effect', label: '效能', icon: <IconArrowRise />, fns: ['effect'], view: Effectiveness },
  { id: 'audit', label: '审计', icon: <IconFile />, fns: ['audit'], view: Audit, children: [['checkpoint', '检查点记录', ['audit']], ['confirmation', '操作确认', ['adminlog']], ['identity', '身份与凭据', ['audit']], ['approval', '流程审批记录', ['audit']], ['unmask', '双人授权', ['unmask']], ['admin', '管理员操作', ['adminlog']]] },
  { id: 'settings', label: '设置', icon: <IconSettings />, fns: ['channels', 'domains', 'access', 'unmask', 'masking', 'commercial', 'vendor', 'languages', 'analysis'], view: p => p.arg === 'languages' ? <Languages {...p} /> : p.arg === 'analysis' ? <Analysis {...p} /> : p.arg === 'vendor' ? <Vendors {...p} /> : p.arg.startsWith('approval') ? <Settings {...p} /> : <Access {...p} />,
    children: [['domains', '组织与资源域', ['domains']], ['access', '角色与授权', ['access', 'unmask', 'masking']], ['perms', '权限分派与商用设置', ['access', 'commercial']], ['approval', '流程审批通道', ['channels']], ['languages', '语言', ['languages']], ['vendor', '服务商访问', ['vendor']], ['analysis', '服务商数据分析', ['analysis']]] },
  { id: 'group', label: '集团', icon: <IconMindMapping />, fns: ['group'], view: Group },
  { id: 'vendor', label: '临时访问', icon: <IconIdcard />, fns: [], view: VendorSelf },
  { id: 'mine', label: '我的', icon: <IconCheckCircle />, fns: [], view: Mine },
]
const Mark = () => <svg viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="7" fill="rgb(var(--primary-6))" /><path d="M5 16h22" stroke="#fff" strokeWidth="2.5" /><circle cx="10" cy="16" r="3.5" fill="#fff" /><rect x="18.5" y="12.5" width="7" height="7" rx="1.5" fill="#fff" /></svg>
const Logo = () => <div className="logo"><Mark /><span>AI Guard Suite</span></div>

function useHash(): [string, string] {
  const read = () => location.hash.replace(/^#\/?/, '')
  const [h, set] = useState(read)
  useEffect(() => { const f = () => { set(read()); scrollTo(0, 0) }; addEventListener('hashchange', f); return () => removeEventListener('hashchange', f) }, [])
  const [page, ...rest] = h.split('/')
  return [page, decodeURIComponent(rest.join('/'))]
}

function useTheme(): [string, () => void] {
  const [theme, set] = useState(() => { try { return localStorage.getItem('aigs-theme') ?? 'light' } catch { return 'light' } })
  useEffect(() => { theme === 'dark' ? document.body.setAttribute('arco-theme', 'dark') : document.body.removeAttribute('arco-theme'); try { localStorage.setItem('aigs-theme', theme) } catch { /* 隐私模式 */ } }, [theme])
  return [theme, () => set(theme === 'dark' ? 'light' : 'dark')]
}

const PROBLEMS: Record<string, string> = { denied: '身份系统没有允许这次登录。', expired: '登录超时，或这个登录链接已经用过。请重新登录。', failed: '和身份系统的对接出错。请联系系统管理员查看控制面日志。', tenant: '你的账号不属于这个租户。', barred: '你的账号已被禁用，或授权已被吊销。请联系安全管理员。' }

function Login() {
  const meta = useData<{ demo: boolean; sso: boolean; sso_name: string; token: boolean }>('/api/meta')
  const users = useData<{ id: string; name: string; title: string; tenant: string }[]>(meta.data?.demo ? '/api/demo/users' : null)
  const [error, setError] = useState(() => PROBLEMS[new URLSearchParams(location.search).get('login') ?? ''] ?? '')
  useEffect(() => { document.body.removeAttribute('arco-theme'); if (location.search) history.replaceState(null, '', location.pathname + location.hash) }, [])
  async function paste(v: any) { try { await api('/api/auth/token', 'POST', { token: v.token.trim() }); location.reload() } catch (e) { setError((e as Error).message) } }
  const sub = !meta.data ? '' : meta.data.demo ? '演示环境，选一个账号进入' : meta.data.sso ? `使用公司账号，跳转到${meta.data.sso_name || '身份系统'}登录` : '使用身份系统签发的令牌'
  return <main className="login"><div className="brand"><Logo /></div>
    <div className="banner"><h2>每次模型和工具调用，都经过检查点</h2><p>先观察，后阻断；能追溯到人，随时可以退回</p>
      <svg viewBox="0 0 380 120" aria-hidden><path d="M30 50H350" stroke="#165dff" strokeWidth="6" />{['准入', '输入', '授权', '返回', '输出'].map((l, i) => <g key={l} transform={`translate(${30 + i * 80} 50)`}>{i === 2 ? <rect x="-17" y="-17" width="34" height="34" rx="5" fill="#f53f3f" /> : <circle r="17" fill="#1d2129" stroke="#4080ff" strokeWidth="5" />}<text y="48" textAnchor="middle" fill="#c9cdd4" fontSize="14">{l}</text></g>)}</svg></div>
    <div className="form"><div><h1>登录 AI Guard Suite</h1><p className="sub">{sub}</p><Failed error={error || meta.error || users.error} />
      {meta.data?.demo ? users.data?.map(u => <Button key={u.id} className="account" onClick={() => signIn(u.tenant || 'main', u.id)}>{u.name}<span>{u.title}</span></Button>)
        : meta.data && <>{meta.data.sso && <Button type="primary" size="large" long onClick={() => signIn()}>{meta.data.sso_name ? `用${meta.data.sso_name}登录` : '用公司账号登录'}</Button>}{meta.data.token && <Form layout="vertical" onSubmit={paste}><Form.Item field="token" label="访问令牌" rules={[{ required: true, message: '请粘贴令牌' }]}><Input.TextArea autoSize={{ minRows: 4, maxRows: 8 }} /></Form.Item><Button type={meta.data.sso ? 'secondary' : 'primary'} long htmlType="submit">{meta.data.sso ? '用令牌登录' : '登录'}</Button></Form>}</>}</div>
      <div className="footer">AI Guard Suite</div></div></main>
}

const sees = (u: User, fns: string[]) => fns.some(f => may(u, f, 'view'))
// 待登记的资产和流程审批记录不属于任何资源域，只管一部分资源域的人看到的总是空的，不如不显示
const shown = (u: User, c: [string, string, string[]]) => sees(u, c[2]) && !(['discovered', 'approval'].includes(c[0]) && Object.values(u.scopes).some(x => x) && !Object.values(u.scopes).some(x => !x))

function Shell({ user }: { user: User }) {
  const [page, arg] = useHash(), [theme, toggle] = useTheme()
  const [collapsed, setCollapsed] = useState(innerWidth < 1200)
  const pages = PAGES.filter(p => p.id === 'vendor' ? user.vendor : p.id === 'mine' ? !user.vendor : sees(user, p.fns)), now = pages.find(p => p.id === page) ?? pages[0]
  const subs = now.children?.filter(c => shown(user, c)), sub = subs?.find(c => c[0] === arg.split('/')[0]) ?? subs?.[0]
  const [open, setOpen] = useState<string[]>(pages.filter(p => p.children).map(p => p.id))
  const todo = useData<any>(may(user, 'overview', 'view') ? '/api/overview' : null, 30000), mine = useData<any[]>('/api/confirmations/mine', 15000), homes = useData<{ items: { id: string; name: string }[] }>('/api/tenants/mine').data?.items ?? []
  const waiting = (mine.data ?? []).filter(x => x.status === 'pending').length
  useEffect(() => { document.title = `${sub?.[1] ?? now.label} | AI Guard Suite` }, [now, sub])
  const counts: Record<string, number> = { 'assets/apps': may(user, 'admission') ? todo.data?.pending_apps : 0, 'assets/servers': todo.data?.pending_tools, 'assets/discovered': todo.data?.new_assets, 'rules/changes': todo.data?.pending_changes, 'assets/identity': todo.data?.identity_todo, 'audit/admin': todo.data?.super_changes, 'settings/access': (todo.data?.unmask_pending ?? 0) + (todo.data?.access_pending ?? 0) }
  const leave = async () => { let url = ''; try { url = (await api('/api/auth/logout', 'POST')).url } catch { /* 会话已经没有了 */ } location.href = url || home(TENANT) }
  const limits = [...new Set(Object.values(user.scopes).flatMap(x => x ?? []))]
  const View = now.view, width = collapsed ? 48 : 220
  return <Layout>
    <div className="navbar"><div className="left"><Logo />{homes.length > 1 ? <Select size="small" value={TENANT} aria-label="切换租户" className="tenant" onChange={v => signIn(v, user.id)} options={homes.map(t => ({ value: t.id, label: t.name }))} /> : TENANT !== 'main' && <Tag className="tenant">{homes[0]?.name ?? TENANT}</Tag>}</div><div className="right">
      <Tooltip content={waiting ? `有 ${waiting} 项操作等你确认` : '没有等你确认的操作'}><Badge count={waiting}><Button shape="circle" icon={<IconCheckCircle />} aria-label="待我确认" onClick={() => { location.hash = '#/mine' }} /></Badge></Tooltip>
      {todo.data && <Tooltip content={`${todo.data.open_alerts} 条未处理的告警`}><Badge count={todo.data.open_alerts} maxCount={99}><Button shape="circle" icon={<IconNotification />} aria-label="未处理的告警" onClick={() => { location.hash = '#/alerts' }} /></Badge></Tooltip>}
      <Tooltip content={theme === 'dark' ? '切换为亮色' : '切换为暗色'}><Button shape="circle" icon={theme === 'dark' ? <IconSunFill /> : <IconMoonFill />} aria-label="切换主题" onClick={toggle} /></Tooltip>
      {limits.length > 0 && <Tooltip content="你只能看到和处理这些资源域里的资产、事件和审计"><Tag className="limits">{limits.join('、')}</Tag></Tooltip>}<span className="who">{user.name}</span>
      <Dropdown position="br" droplist={<Menu onClickMenuItem={leave}><Menu.Item key="out"><IconPoweroff style={{ marginRight: 8 }} />退出登录</Menu.Item></Menu>}><Avatar size={32} style={{ cursor: 'pointer', background: 'rgb(var(--primary-6))' }}>{user.name.slice(0, 1)}</Avatar></Dropdown>
    </div></div>
    <Layout>
      <Layout.Sider className="sider" width={width} collapsed={collapsed} trigger={null} collapsible><nav className="menu" aria-label="主导航">
        <Menu collapse={collapsed} selectedKeys={[sub ? `${now.id}/${sub[0]}` : now.id]} openKeys={open} onClickSubMenu={(_, k) => setOpen(k)} onClickMenuItem={k => { location.hash = `#/${k}` }}>
          {pages.map(p => p.children ? <Menu.SubMenu key={p.id} title={<>{p.icon}{p.label}</>}>{p.children.filter(c => shown(user, c)).map(c => <Menu.Item key={`${p.id}/${c[0]}`}>{c[1]}{counts[`${p.id}/${c[0]}`] > 0 && <span className="count-tag" title="待处理">{counts[`${p.id}/${c[0]}`]}</span>}</Menu.Item>)}</Menu.SubMenu> : <Menu.Item key={p.id}>{p.icon}{p.label}</Menu.Item>)}
        </Menu></nav><button className="collapse" aria-label={collapsed ? '展开菜单' : '收起菜单'} onClick={() => setCollapsed(!collapsed)}>{collapsed ? <IconMenuUnfold /> : <IconMenuFold />}</button></Layout.Sider>
      <div className="content" style={{ paddingLeft: width, flex: 1 }}><div className="inner"><Breadcrumb className="breadcrumb"><Breadcrumb.Item>{now.label}</Breadcrumb.Item>{sub && <Breadcrumb.Item>{sub[1]}</Breadcrumb.Item>}</Breadcrumb>
        {todo.data?.channels_down?.length > 0 && <Alert type="warning" style={{ marginBottom: 16 }} content={<>{todo.data.channels_down.join('、')}推送失败，流程审批改用{todo.data.channels_down.includes('邮件') ? '' : '邮件和'}控制台待办。<Link href="#/settings/approval">去查看</Link></>} />}
        {user.note && <Alert type="warning" style={{ marginBottom: 16 }} content={user.note} />}
        <main key={now.id + (sub?.[0] ?? '')}><View user={user} arg={arg || sub?.[0] || ''} /></main></div><div className="footer">AI Guard Suite</div></div>
    </Layout></Layout>
}

function App() {
  const [me, setMe] = useState<User | null>(null), [error, setError] = useState(''), [out, setOut] = useState(false)
  const load = () => { setError(''); api<{ signed_in: boolean }>('/api/meta').then(async m => m.signed_in ? setMe(await api<User>('/api/me')) : setOut(true)).catch(e => e instanceof Denied ? setOut(true) : setError(e.message)) }
  useEffect(load, [])
  if (out) return <Login />
  if (me) return <Providers><Shell user={me} /></Providers>
  return error ? <div style={{ padding: 40 }}><Failed error={error} retry={load} /><Button onClick={async () => { await api('/api/auth/logout', 'POST').catch(() => null); location.href = home(TENANT) }}>换一个账号</Button></div> : null
}

createRoot(document.getElementById('root')!).render(<StrictMode><ConfigProvider locale={zhCN}><App /></ConfigProvider></StrictMode>)
