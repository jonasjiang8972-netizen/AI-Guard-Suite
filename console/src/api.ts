import { useCallback, useEffect, useRef, useState } from 'react'

// 令牌只放内存和 sessionStorage，关掉标签页即失效
const KEY = 'aigs-token'
let token = ''
// 其他租户的控制台在 /t/<编号>/ 下，接口也在同一个前缀下
export const TENANT = location.pathname.match(/^\/t\/([^/]+)/)?.[1] ?? 'main'
const BASE = TENANT === 'main' ? '' : `/t/${TENANT}`
try { token = sessionStorage.getItem(KEY) ?? '' } catch { /* 隐私模式下不可用 */ }

export const hasToken = () => token !== ''
export function setToken(t: string) {
  token = t
  try { t ? sessionStorage.setItem(KEY, t) : sessionStorage.removeItem(KEY) } catch { /* 同上 */ }
}

export async function api<T = any>(path: string, method = 'GET', body?: unknown): Promise<T> {
  let r: Response
  try {
    r = await fetch(BASE + path, {
      method,
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    })
  } catch {
    throw new Error('连不上控制面，请检查网络或服务状态')
  }
  if (r.status === 401 && token) { setToken(''); location.reload() }
  const data = await r.json().catch(() => null)
  if (!r.ok) throw new Error(typeof data?.detail === 'string' ? data.detail : `请求失败（${r.status}）`)
  return data
}

/** 上传文本文件（盘点清单）。 */
export async function upload<T = any>(path: string, text: string): Promise<T> {
  const r = await fetch(BASE + path, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'text/plain' }, body: text }).catch(() => { throw new Error('连不上控制面，请检查网络或服务状态') })
  const data = await r.json().catch(() => null)
  if (!r.ok) throw new Error(typeof data?.detail === 'string' ? data.detail : `导入失败（${r.status}）`)
  return data
}

export async function download(path: string, name: string) {
  const r = await fetch(BASE + path, { headers: { Authorization: `Bearer ${token}` } })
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
  const load = useCallback(async () => {
    if (!path) return
    try {
      const d = await api<T>(path)
      if (current.current === path) { setData(d); setError(''); setAt(new Date()) }
    } catch (e) {
      if (current.current === path) setError((e as Error).message)
    }
  }, [path])
  useEffect(() => {
    load()
    if (!every) return
    // 标签页切到后台就不刷新，切回来马上刷新一次
    const t = setInterval(() => { if (!document.hidden) load() }, every), back = () => { if (!document.hidden) load() }
    document.addEventListener('visibilitychange', back)
    return () => { clearInterval(t); document.removeEventListener('visibilitychange', back) }
  }, [load, every])
  return { data, error, at, reload: load }
}

export type User = { id: string; name: string; roles: string[]; perms: Record<string, 'view' | 'edit'>; modules: Record<string, boolean>; scopes: Record<string, string[] | null> }
/** 能不能看或改功能清单里的某一项。接口会再查一遍，这里只决定显示什么。 */
export const may = (u: User, fn: string, act: 'view' | 'edit' = 'edit') => act === 'view' ? fn in u.perms : u.perms[fn] === 'edit'
export const can = (u: User, ...roles: string[]) => roles.some(r => u.roles.includes(r))
