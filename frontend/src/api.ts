import { tr, trServer } from './i18n'

export type Role = 'admin' | 'analyst' | 'read_only'
export const ROLE_LABEL: Record<Role, string> = { admin: tr('admin'), analyst: tr('analyst'), read_only: tr('read only') }
export type Me = { id: string; username: string; role: Role }

export class ApiError extends Error {
  constructor(public status: number, public error: string, message: string, public body: unknown = null) {
    super(message)
  }
}

/** Same-origin fetch. A 401 outside /api/auth/me sends the user to /login. */
export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (init.body !== undefined && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  const res = await fetch(path, { ...init, headers, credentials: 'same-origin' })
  if (res.status === 401 && path !== '/api/auth/me' && path !== '/api/auth/login') {
    window.location.assign('/login')
  }
  const text = await res.text()
  const body = text ? JSON.parse(text) : null
  if (!res.ok) {
    throw new ApiError(res.status, body?.error ?? 'error', trServer(body?.message ?? res.statusText), body)
  }
  return body as T
}
