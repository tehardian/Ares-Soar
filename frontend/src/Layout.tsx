import { useEffect, useState } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { useAuth } from './auth'
import { NAV } from './nav'

type Ready = { ok: boolean | null; detail: string }

export function useReady(): Ready {
  const [ready, setReady] = useState<Ready>({ ok: null, detail: 'checking' })
  useEffect(() => {
    const check = () =>
      fetch('/ready')
        .then(async (r) => {
          const b = await r.json().catch(() => ({}))
          setReady({ ok: r.ok, detail: r.ok ? 'all dependencies ready' : `unavailable: ${b.message ?? r.status}` })
        })
        .catch(() => setReady({ ok: false, detail: 'backend unreachable' }))
    check()
    const t = setInterval(check, 30_000)
    return () => clearInterval(t)
  }, [])
  return ready
}

export function Layout() {
  const { user, logout } = useAuth()
  const ready = useReady()
  if (!user) return null
  const dot = ready.ok === null ? 'unknown' : ready.ok ? 'ok' : 'bad'

  return (
    <div className="shell">
      <nav className="sidebar" aria-label="Main">
        <div className="brand">ARES SOAR</div>
        {NAV.map((g) => {
          const items = g.items.filter((i) => !i.roles || i.roles.includes(user.role))
          if (items.length === 0) return null
          return (
            <div key={g.group}>
              <div className="nav-group">{g.group}</div>
              {items.map((i) => (
                <NavLink key={i.path} to={i.path} end className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}>
                  <span>{i.label}</span>
                  {i.phase > 1 && <span className="phase">P{i.phase}</span>}
                </NavLink>
              ))}
            </div>
          )
        })}
      </nav>
      <header className="topbar">
        <span title={ready.detail} aria-label={`Readiness: ${ready.detail}`}>
          <span className={`dot ${dot}`} />
        </span>
        <span>{user.username}</span>
        <span className="badge cyan">{user.role}</span>
        <button onClick={logout}>Log out</button>
      </header>
      <main className="workspace">
        <Outlet />
      </main>
    </div>
  )
}
