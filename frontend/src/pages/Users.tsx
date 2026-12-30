import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { UserPlus } from 'lucide-react'
import { ROLE_LABEL, api, type Role } from '../api'
import { tr } from '../i18n'
import { Badge, Button, Card, Heads, Loading, PageHeader, field, label, table, ErrorNote } from '../ui'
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
      <PageHeader title={tr('Users and Roles')} subtitle={tr('Accounts and their access level')} />
      {error && <ErrorNote>{error}</ErrorNote>}
      <Card title={tr('New user')}>
        <form onSubmit={create} className="grid items-end gap-3 md:grid-cols-[1fr_1fr_160px_auto]">
          <label>
            <span className={label}>{tr('Username')}</span>
            <input className={field} value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required />
          </label>
          <label>
            <span className={label}>{tr('Initial password (12+ chars)')}</span>
            <input className={field} type="password" autoComplete="new-password" minLength={12} value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })} required />
          </label>
          <label>
            <span className={label}>{tr('Role')}</span>
            <select className={field} value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
              {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
            </select>
          </label>
          <Button variant="primary">
            <UserPlus className="size-4" aria-hidden /> {tr('Create')}
          </Button>
        </form>
      </Card>
      <Card title={tr('Accounts')}>
        {!users && !error && <Loading />}
        {users && <div className={table.wrap}>
          <table className={table.table}>
            <thead>
              <tr>
                <Heads cols={["Username", "Role", "Status", "Created (UTC)"]} />
              </tr>
            </thead>
            <tbody>
              {users.map((u) => {
                const self = u.id === me?.id
                return (
                  <tr key={u.id} className={table.tr}>
                    <td className={`${table.td} font-medium`}>
                      {u.username} {self && <Badge tone="action">{tr('you')}</Badge>}
                    </td>
                    <td className={table.td}>
                      <select className={`${field} w-36!`} aria-label={tr('Role for {name}', { name: u.username })} value={u.role} disabled={self}
                        onChange={(e) => window.confirm(tr('Change {name} from {from} to {to}?', { name: u.username, from: ROLE_LABEL[u.role], to: ROLE_LABEL[e.target.value as Role] })) && patch(u.id, { role: e.target.value as Role })}>
                        {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
                      </select>
                    </td>
                    <td className={table.td}>
                      <label className="inline-flex cursor-pointer items-center gap-2">
                        <input type="checkbox" className="size-4" aria-label={tr('Active: {name}', { name: u.username })} checked={u.is_active} disabled={self}
                          onChange={(e) => (e.target.checked || window.confirm(tr('Disable {name}? They will no longer be able to sign in.', { name: u.username }))) && patch(u.id, { is_active: e.target.checked })} />
                        <Badge tone={u.is_active ? "ok" : "neutral"}>{u.is_active ? tr('active') : tr('disabled')}</Badge>
                      </label>
                    </td>
                    <td className={`${table.td} text-ink-2 tabular-nums`}>{when(u.created_at)}</td>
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
