import { useCallback, useEffect, useRef, useState } from 'react'

// 登录状态在 HttpOnly 的 Cookie 里，页面脚本读不到。每个请求都带上这个头，别的网站伪造不了
const PAGE = { 'X-AIGS-Console': '1' }
// 其他租户的控制台在 /t/<编号>/ 下，接口也在同一个前缀下
export const TENANT = location.pathname.match(/^\/t\/([^/]+)/)?.[1] ?? 'main'
export const home = (tenant: string) => tenant === 'main' || !tenant ? '/' : `/t/${tenant}/`
const BASE = home(TENANT).slice(0, -1)
/** 去统一登录，登录后回到现在这一页。 */
export const signIn = (tenant = TENANT, hint = '') => { location.href = `${home(tenant)}api/auth/login?${new URLSearchParams({ next: tenant === TENANT ? location.hash.replace(/^#\/?/, '') : '', ...(hint ? { login_hint: hint } : {}) })}` }
// 登录过之后再遇到 401，就是会话过期了：刷新页面，回到登录页
let signedIn = false
export class Denied extends Error {}

export async function api<T = any>(path: string, method = 'GET', body?: unknown, poll = false): Promise<T> {
  let r: Response
  try {
    r = await fetch(BASE + path, {
      method,
      headers: { 'X-AIGS-Console': poll ? 'poll' : '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    })
  } catch {
    throw new Error('连不上控制面，请检查网络或服务状态')
  }
  const data = await r.json().catch(() => null)
  if (r.status === 401) { if (signedIn) location.reload(); throw new Denied(data?.detail ?? '请先登录') }
  if (path === '/api/me') signedIn = r.ok
  if (!r.ok) throw new Error(typeof data?.detail === 'string' ? data.detail : `请求失败（${r.status}）`)
  return data
}

/** 上传文件（盘点清单、识别项）。 */
export async function upload<T = any>(path: string, text: string | Blob): Promise<T> {
  const r = await fetch(BASE + path, { method: 'POST', headers: { ...PAGE, 'Content-Type': typeof text === 'string' ? 'text/plain' : 'application/octet-stream' }, body: text }).catch(() => { throw new Error('连不上控制面，请检查网络或服务状态') })
  const data = await r.json().catch(() => null)
  if (!r.ok) throw new Error(typeof data?.detail === 'string' ? data.detail : `导入失败（${r.status}）`)
  return data
}

export async function download(path: string, name: string) {
  const r = await fetch(BASE + path, { headers: PAGE })
  if (!r.ok) throw new Error((await r.json().catch(() => null))?.detail ?? '导出失败')
  const a = document.createElement('a')
  a.href = URL.createObjectURL(await r.blob())
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}

/** 读数据并定时刷新。刷新失败时保留旧数据，同时给出错误，避免把旧数据当成没有风险。 */
export function useData<T = any>(path: string | null, every = 0) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState('')
  const [at, setAt] = useState<Date | null>(null)
  const current = useRef(path)
  current.current = path
  const load = useCallback(async (poll = false) => {
    if (!path) return
    try {
      const d = await api<T>(path, 'GET', undefined, poll)
      if (current.current === path) { setData(d); setError(''); setAt(new Date()) }
    } catch (e) {
      if (current.current === path) setError((e as Error).message)
    }
  }, [path])
  useEffect(() => {
    load()
    if (!every) return
    // 标签页切到后台就不刷新，切回来马上刷新一次
    const t = setInterval(() => { if (!document.hidden) load(true) }, every), back = () => { if (!document.hidden) load() }
    document.addEventListener('visibilitychange', back)
    return () => { clearInterval(t); document.removeEventListener('visibilitychange', back) }
  }, [load, every])
  const reload = useCallback(() => load(), [load])
  return { data, error, at, reload }
}

export type User = { id: string; name: string; roles: string[]; perms: Record<string, 'view' | 'edit'>; modules: Record<string, boolean>; scopes: Record<string, string[] | null>; note?: string; vendor?: boolean }
/** 能不能看或改功能清单里的某一项。接口会再查一遍，这里只决定显示什么。 */
export const may = (u: User, fn: string, act: 'view' | 'edit' = 'edit') => act === 'view' ? fn in u.perms : u.perms[fn] === 'edit'
export const can = (u: User, ...roles: string[]) => roles.some(r => u.roles.includes(r))
