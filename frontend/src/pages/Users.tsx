import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { api, type Role } from '../api'
import { useAuth } from '../auth'

type User = { id: string; username: string; role: Role; is_active: boolean; created_at: string }
const ROLES: Role[] = ['admin', 'analyst', 'read_only']

export function Users() {
  const { user: me } = useAuth()
  const [users, setUsers] = useState<User[]>([])
  const [error, setError] = useState('')
  const [form, setForm] = useState({ username: '', password: '', role: 'analyst' as Role })

  const refresh = useCallback(() => {
    api<User[]>('/api/users').then(setUsers).catch((e) => setError(e.message))
  }, [])
  useEffect(refresh, [refresh])

  const run = async (fn: () => Promise<unknown>) => {
    setError('')
    try {
      await fn()
      refresh()
    } catch (e) {
      setError((e as Error).message)
    }
  }

  const create = (e: FormEvent) => {
    e.preventDefault()
    run(async () => {
      await api('/api/users', { method: 'POST', body: JSON.stringify(form) })
      setForm({ username: '', password: '', role: 'analyst' })
    })
  }
  const patch = (id: string, change: Partial<Pick<User, 'role' | 'is_active'>>) =>
    run(() => api(`/api/users/${id}`, { method: 'PATCH', body: JSON.stringify(change) }))

  return (
    <div>
      <h1>Users and Roles</h1>
      {error && <div className="panel error" role="alert">{error}</div>}
      <form className="panel row" onSubmit={create}>
        <label>
          Username
          <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required />
        </label>
        <label>
          Initial password (12+ chars)
          <input type="password" autoComplete="new-password" minLength={12} value={form.password}
            onChange={(e) => setForm({ ...form, password: e.target.value })} required />
        </label>
        <label>
          Role
          <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
            {ROLES.map((r) => <option key={r}>{r}</option>)}
          </select>
        </label>
        <button className="primary">Create user</button>
      </form>
      <div className="panel">
        <table>
          <thead>
            <tr><th>Username</th><th>Role</th><th>Active</th><th>Created</th></tr>
          </thead>
          <tbody>
            {users.map((u) => {
              const self = u.id === me?.id
              return (
                <tr key={u.id}>
                  <td>{u.username}{self && ' (you)'}</td>
                  <td>
                    <select aria-label={`Role for ${u.username}`} value={u.role} disabled={self}
                      onChange={(e) => patch(u.id, { role: e.target.value as Role })}>
                      {ROLES.map((r) => <option key={r}>{r}</option>)}
                    </select>
                  </td>
                  <td>
                    <input type="checkbox" aria-label={`Active: ${u.username}`} checked={u.is_active} disabled={self}
                      onChange={(e) => patch(u.id, { is_active: e.target.checked })} />
                  </td>
                  <td>{new Date(u.created_at).toLocaleDateString()}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
