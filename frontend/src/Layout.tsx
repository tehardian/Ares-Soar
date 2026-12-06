import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { LogOut, Shield } from 'lucide-react'
import { useAuth } from './auth'
import { ALL_ITEMS, CURRENT_PHASE, NAV } from './nav'
import { Badge, Button, StatusDot } from './ui'

type Ready = { ok: boolean | null; detail: string }

export function useReady(): Ready {
  const [ready, setReady] = useState<Ready>({ ok: null, detail: 'checking' })
  useEffect(() => {
    const check = () =>
      fetch('/ready')
        .then(async (r) => {
          const b = await r.json().catch(() => ({}))
          setReady({ ok: r.ok, detail: r.ok ? 'All dependencies ready' : `Unavailable: ${b.message ?? r.status}` })
        })
        .catch(() => setReady({ ok: false, detail: 'Backend unreachable' }))
    check()
    const t = setInterval(check, 30_000)
    return () => clearInterval(t)
  }, [])
  return ready
}

export function Layout() {
  const { user, logout } = useAuth()
  const ready = useReady()
  const { pathname } = useLocation()
  if (!user) return null
  const current = ALL_ITEMS.find((i) => i.path === pathname || (i.path !== '/' && pathname.startsWith(`${i.path}/`)))

  return (
    <div className="grid min-h-screen grid-cols-[248px_1fr] grid-rows-[56px_1fr]">
      <nav aria-label="Main" className="row-span-2 overflow-y-auto border-r border-line bg-panel">
        <div className="flex h-14 items-center gap-2 border-b border-line px-5">
          <Shield className="size-5 text-accent" aria-hidden />
          <span className="font-semibold tracking-[0.18em] text-fg">ARES</span>
          <span className="text-xs text-muted">SOAR</span>
        </div>
        <div className="space-y-5 px-3 py-4">
          {NAV.map((g) => {
            const items = g.items.filter((i) => !i.roles || i.roles.includes(user.role))
            if (items.length === 0) return null
            return (
              <div key={g.group}>
                <div className="px-2 pb-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted/80">{g.group}</div>
                {items.map((i) => (
                  <NavLink
                    key={i.path}
                    to={i.path}
                    end={i.path === '/'}
                    className={({ isActive }) =>
                      `group flex items-center gap-2.5 rounded-md px-2 py-1.5 transition-colors ${
                        isActive ? 'bg-brand/15 text-fg ring-1 ring-inset ring-brand/30' : 'text-muted hover:bg-panel-2 hover:text-fg'
                      }`
                    }
                  >
                    <i.icon className="size-4 shrink-0" aria-hidden />
                    <span className="flex-1 truncate">{i.label}</span>
                    {i.phase > CURRENT_PHASE && <span className="text-[10px] text-muted/60">P{i.phase}</span>}
                  </NavLink>
                ))}
              </div>
            )
          })}
        </div>
      </nav>

      <header className="flex items-center justify-between border-b border-line bg-panel/80 px-6 backdrop-blur">
        <div className="text-muted">{current?.label ?? ''}</div>
        <div className="flex items-center gap-4">
          <span className="flex items-center gap-2 text-xs text-muted" title={ready.detail}>
            <StatusDot ok={ready.ok} />
            <span className="sr-only sm:not-sr-only">{ready.ok ? 'Operational' : ready.ok === null ? 'Checking' : 'Degraded'}</span>
          </span>
          <div className="h-5 w-px bg-line" />
          <span className="font-medium">{user.username}</span>
          <Badge tone="cyan">{user.role}</Badge>
          <Button variant="ghost" onClick={logout} aria-label="Log out">
            <LogOut className="size-4" aria-hidden />
          </Button>
        </div>
      </header>

      <main className="overflow-auto p-6">
        <div className="mx-auto max-w-7xl">
          <Outlet />
        </div>
      </main>
    </div>
  )
}
