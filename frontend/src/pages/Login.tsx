import { useState, type FormEvent } from 'react'
import { Navigate } from 'react-router-dom'
import { Loader2 } from 'lucide-react'
import { ApiError } from '../api'
import { tr } from '../i18n'
import { useAuth } from '../auth'
import { Button, field, label, ErrorNote } from '../ui'
import { PrefButtons } from '../prefs'

export function Login() {
  const { user, login } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  if (user) return <Navigate to="/" replace />

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await login(username, password)
    } catch (err) {
      const status = err instanceof ApiError ? err.status : 0
      setError(status === 429 ? tr('Too many attempts. Try again later.') : status === 401 ? tr('Invalid username or password.') : tr('Login failed.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid min-h-screen place-items-center bg-surface-0 p-4">
      <form onSubmit={submit} className="w-full max-w-sm space-y-5 rounded-2 border border-line-1 bg-surface-1 p-6">
        <div>
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-baseline gap-2">
              <span className="font-semibold tracking-[0.2em]">ARES</span>
              <span className="font-mono text-[11px] tracking-[0.06em] text-ink-2">SOAR</span>
            </div>
            <PrefButtons />
          </div>
          <p className="mt-2 text-ink-2">{tr('Sign in to the security operations console')}</p>
        </div>
        <label className="block">
          <span className={label}>{tr('Username')}</span>
          <input className={field} autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
        </label>
        <label className="block">
          <span className={label}>{tr('Password')}</span>
          <input className={field} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </label>
        {error && <ErrorNote>{error}</ErrorNote>}
        <Button variant="primary" className="w-full" disabled={busy}>
          {busy && <Loader2 className="size-4 animate-spin" aria-hidden />}
          {tr('Sign in')}
        </Button>
      </form>
    </div>
  )
}
