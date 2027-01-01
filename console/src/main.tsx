import { type ComponentType, StrictMode, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { type User, api, can, hasToken, setToken, useData } from './api'
import { Alerts } from './pages/Alerts'
import { Assets } from './pages/Assets'
import { Audit } from './pages/Audit'
import { Mine } from './pages/Mine'
import { Overview } from './pages/Overview'
import { Rules } from './pages/Rules'
import { Failed, Providers } from './ui'
import './style.css'

const READERS = ['operator', 'sysadmin', 'secadmin', 'auditor', 'approver']
const PAGES: [string, string, string[], ComponentType<{ user: User; arg: string }>][] = [
  ['overview', '总览', READERS, Overview], ['assets', '资产', READERS, Assets], ['alerts', '事件', READERS, Alerts],
  ['rules', '策略', READERS, Rules], ['audit', '审计', READERS, Audit], ['mine', '待我确认', [], Mine],
]

function useHash(): [string, string] {
  const read = () => location.hash.replace(/^#\/?/, '')
  const [h, set] = useState(read)
  useEffect(() => { const f = () => set(read()); addEventListener('hashchange', f); return () => removeEventListener('hashchange', f) }, [])
  const [page, ...rest] = h.split('/')
  return [page, decodeURIComponent(rest.join('/'))]
}

function Login() {
  const meta = useData<{ demo: boolean }>('/api/meta')
  const users = useData<{ id: string; name: string; title: string }[]>(meta.data?.demo ? '/api/demo/users' : null)
  const [error, setError] = useState('')
  async function enter(id: string) {
    try { setToken((await api<{ token: string }>(`/api/demo/login/${id}`, 'POST')).token); location.hash = ''; location.reload() } catch (e) { setError((e as Error).message) }
  }
  async function paste(f: FormData) {
    setToken(String(f.get('token')).trim())
    try { await api('/api/me'); location.reload() } catch (e) { setToken(''); setError((e as Error).message) }
  }
  return <main className="login">
    <h1>AI Guard Suite</h1>
    <Failed error={error || meta.error || users.error} />
    {meta.data?.demo ? <><p>演示环境。选一个账号进入，不同角色看到的页面和按钮不同。</p>
      <ul>{users.data?.map(u => <li key={u.id}><button onClick={() => enter(u.id)}><strong>{u.name}</strong><span>{u.title}</span></button></li>)}</ul></>
      : meta.data && <form action={paste}><label>身份系统签发的访问令牌<textarea name="token" rows={4} required /></label><button className="primary">登录</button></form>}
  </main>
}

function Shell({ user }: { user: User }) {
  const [page, arg] = useHash()
  const pages = PAGES.filter(p => !p[2].length || can(user, ...p[2]))
  const now = pages.find(p => p[0] === page) ?? pages[0]
  const Page = now[3]
  useEffect(() => { document.title = `${now[1]} | AI Guard Suite` }, [now])
  return <div className="shell">
    <nav aria-label="主导航"><p className="brand">AI Guard Suite</p>
      {pages.map(([id, label]) => <a key={id} href={`#/${id}`} aria-current={id === now[0] ? 'page' : undefined}>{label}</a>)}
      <div className="who"><strong>{user.name}</strong><button className="link" onClick={() => { setToken(''); location.hash = ''; location.reload() }}>退出</button></div>
    </nav>
    <main key={now[0]}><Page user={user} arg={arg} /></main>
  </div>
}

function App() {
  const me = useData<User>(hasToken() ? '/api/me' : null)
  if (!hasToken()) return <Login />
  if (me.data) return <Providers><Shell user={me.data} /></Providers>
  return <main className="login"><Failed error={me.error} retry={me.reload} /></main>
}

createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>)
