import { useState, type FormEvent } from 'react'
import { ROLE_LABEL, api } from '../api'
import { tr } from '../i18n'
import { useAuth } from '../auth'
import { Badge, Button, Card, ErrorNote, PageHeader, field, label } from '../ui'
import { Appearance } from '../prefs'

export function Settings() {
  const { user } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setMsg(null)
    try {
      await api('/api/auth/password', { method: 'POST', body: JSON.stringify({ current_password: current, new_password: next }) })
      setCurrent('')
      setNext('')
      setMsg({ ok: true, text: tr('Password changed.') })
    } catch (err) {
      setMsg({ ok: false, text: (err as Error).message })
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader title={tr('Settings')} subtitle={tr('Your account and how ARES looks')} />
      <Card title={tr('Account')}>
        <p className="text-sm">
          <span className="font-mono">{user?.username}</span> <Badge tone="action">{user && ROLE_LABEL[user.role]}</Badge>
        </p>
      </Card>
      <Appearance />
      <Card title={tr('Change password')}>
        <form className="max-w-sm space-y-3" onSubmit={submit}>
          <div>
            <label className={label} htmlFor="cur-pw">{tr('Current password')}</label>
            <input id="cur-pw" type="password" autoComplete="current-password" className={field} value={current} onChange={(e) => setCurrent(e.target.value)} required />
          </div>
          <div>
            <label className={label} htmlFor="new-pw">{tr('New password')}</label>
            <input id="new-pw" type="password" autoComplete="new-password" className={field} value={next} onChange={(e) => setNext(e.target.value)} required />
          </div>
          {msg && (msg.ok ? <p role="status" className="text-state-ok">{msg.text}</p> : <ErrorNote>{msg.text}</ErrorNote>)}
          <Button variant="primary" type="submit">{tr('Change password')}</Button>
        </form>
      </Card>
    </div>
  )
}
