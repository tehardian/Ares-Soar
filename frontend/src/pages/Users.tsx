import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { UserPlus } from 'lucide-react'
import { api, type Role } from '../api'
import { Badge, Button, Card, Loading, PageHeader, field, table } from '../ui'
import { useAuth } from '../auth'
import { when } from '../soc'

type User = { id: string; username: string; role: Role; is_active: boolean; created_at: string }
const ROLES: Role[] = ['admin', 'analyst', 'read_only']

export function Users() {
  const { user: me } = useAuth()
  const [users, setUsers] = useState<User[] | null>(null)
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
    <div className="space-y-6">
      <PageHeader title="Users and Roles" subtitle="Accounts and their access level" />
      {error && (
        <div role="alert" className="rounded-md border border-danger/30 bg-danger/10 px-3 py-2 text-danger">{error}</div>
      )}
      <Card title="New user">
        <form onSubmit={create} className="grid items-end gap-3 md:grid-cols-[1fr_1fr_160px_auto]">
          <label className="space-y-1.5">
            <span className="text-xs font-medium text-muted">Username</span>
            <input className={field} value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required />
          </label>
          <label className="space-y-1.5">
            <span className="text-xs font-medium text-muted">Initial password (12+ chars)</span>
            <input className={field} type="password" autoComplete="new-password" minLength={12} value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })} required />
          </label>
          <label className="space-y-1.5">
            <span className="text-xs font-medium text-muted">Role</span>
            <select className={field} value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
              {ROLES.map((r) => <option key={r}>{r}</option>)}
            </select>
          </label>
          <Button variant="primary">
            <UserPlus className="size-4" aria-hidden /> Create
          </Button>
        </form>
      </Card>
      <Card title="Accounts">
        {!users && !error && <Loading />}
        {users && <div className={table.wrap}>
          <table className={table.table}>
            <thead>
              <tr>
                {["Username", "Role", "Status", "Created (UTC)"].map((h) => <th key={h} className={table.th}>{h}</th>)}
              </tr>
            </thead>
            <tbody>
              {users.map((u) => {
                const self = u.id === me?.id
                return (
                  <tr key={u.id} className={table.tr}>
                    <td className={`${table.td} font-medium`}>
                      {u.username} {self && <Badge tone="action">you</Badge>}
                    </td>
                    <td className={table.td}>
                      <select className={`${field} w-36!`} aria-label={`Role for ${u.username}`} value={u.role} disabled={self}
                        onChange={(e) => window.confirm(`Change ${u.username} from ${u.role} to ${e.target.value}?`) && patch(u.id, { role: e.target.value as Role })}>
                        {ROLES.map((r) => <option key={r}>{r}</option>)}
                      </select>
                    </td>
                    <td className={table.td}>
                      <label className="inline-flex cursor-pointer items-center gap-2">
                        <input type="checkbox" className="size-4 accent-brand" aria-label={`Active: ${u.username}`} checked={u.is_active} disabled={self}
                          onChange={(e) => (e.target.checked || window.confirm(`Disable ${u.username}? They will no longer be able to sign in.`)) && patch(u.id, { is_active: e.target.checked })} />
                        <Badge tone={u.is_active ? "ok" : "neutral"}>{u.is_active ? "active" : "disabled"}</Badge>
                      </label>
                    </td>
                    <td className={`${table.td} text-muted tabular-nums`}>{when(u.created_at)}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>}
      </Card>
    </div>
  )
}
