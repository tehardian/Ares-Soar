import { useState, type FormEvent } from 'react'
import { Navigate } from 'react-router-dom'
import { Loader2, Shield } from 'lucide-react'
import { ApiError } from '../api'
import { useAuth } from '../auth'
import { Button, field } from '../ui'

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
      setError(status === 429 ? 'Too many attempts. Try again later.' : status === 401 ? 'Invalid username or password.' : 'Login failed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid min-h-screen place-items-center bg-[radial-gradient(ellipse_at_top,rgb(59_130_246/0.18),transparent_60%)] p-4">
      <form onSubmit={submit} className="w-full max-w-sm space-y-5 rounded-2xl border border-line bg-panel/90 p-8 shadow-2xl shadow-black/40">
        <div className="flex flex-col items-center gap-3 text-center">
          <div className="grid size-12 place-items-center rounded-xl bg-brand/15 text-accent ring-1 ring-brand/30">
            <Shield className="size-6" aria-hidden />
          </div>
          <div>
            <h1 className="text-lg font-semibold tracking-tight">ARES SOAR</h1>
            <p className="text-muted">Sign in to the security operations console</p>
          </div>
        </div>
        <label className="block space-y-1.5">
          <span className="text-xs font-medium text-muted">Username</span>
          <input className={field} autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
        </label>
        <label className="block space-y-1.5">
          <span className="text-xs font-medium text-muted">Password</span>
          <input className={field} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </label>
        {error && (
          <div role="alert" className="rounded-md border border-danger/30 bg-danger/10 px-3 py-2 text-danger">
            {error}
          </div>
        )}
        <Button variant="primary" className="w-full py-2" disabled={busy}>
          {busy && <Loader2 className="size-4 animate-spin" aria-hidden />}
          Sign in
        </Button>
      </form>
    </div>
  )
}
