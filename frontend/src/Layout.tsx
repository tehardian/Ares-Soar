import { useEffect, useRef, useState } from 'react'
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom'
import { LogOut, Menu } from 'lucide-react'
import { ROLE_LABEL } from './api'
import { useAuth } from './auth'
import { tr } from './i18n'
import { ALL_ITEMS, NAV, mayOpen } from './nav'
import { PrefButtons } from './prefs'
import { Badge, Button, EmptyState, StatusDot } from './ui'

type Ready = { ok: boolean | null; detail: string }

export function useReady(): Ready {
  const [ready, setReady] = useState<Ready>({ ok: null, detail: tr('Checking') })
  useEffect(() => {
    const check = () =>
      fetch('/ready')
        .then(async (r) => {
          const b = await r.json().catch(() => ({}))
          setReady({ ok: r.ok, detail: r.ok ? tr('All dependencies ready') : tr('Unavailable: {what}', { what: b.message ?? r.status }) })
        })
        .catch(() => setReady({ ok: false, detail: tr('Backend unreachable') }))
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
  const [menu, setMenu] = useState(false) // below lg the nav is a drawer
  const navRef = useRef<HTMLElement>(null)
  useEffect(() => setMenu(false), [pathname])
  useEffect(() => {
    if (!menu) return
    navRef.current?.querySelector('a')?.focus()
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      setMenu(false)
      document.getElementById('menu-button')?.focus()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [menu])
  if (!user) return null
  const current = ALL_ITEMS.find((i) => i.path === pathname || (i.path !== '/' && pathname.startsWith(`${i.path}/`)))
  const group = NAV.find((g) => g.items.some((i) => i === current))?.group

  return (
    <div className="min-h-screen lg:pl-58">
      {menu && <div className="fixed inset-0 z-20 bg-surface-0/70 lg:hidden" onClick={() => setMenu(false)} aria-hidden />}
      <nav ref={navRef} id="main-nav" aria-label={tr('Main')} className={`fixed inset-y-0 left-0 z-30 w-58 overflow-y-auto border-r border-line-1 bg-surface-1 lg:block ${menu ? 'block' : 'hidden'}`}>
        <div className="flex h-12 items-baseline gap-2 border-b border-line-1 px-4 leading-[48px]">
          <span className="text-sm font-semibold tracking-[0.2em]">ARES</span>
          <span className="font-mono text-[11px] tracking-[0.06em] text-ink-2">SOAR</span>
        </div>
        <div className="space-y-3 px-2 py-3">
          {NAV.map((g) => {
            const items = g.items.filter((i) => mayOpen(i, user.role))
            if (items.length === 0) return null
            return (
              <div key={g.group}>
                <div className="px-2 pb-1 font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-ink-2">{tr(g.group)}</div>
                {items.map((i) => (
                  <NavLink
                    key={i.path}
                    to={i.path}
                    end={i.path === '/'}
                    className={({ isActive }) =>
                      `group flex h-7 items-center gap-2.5 rounded-1 px-2 transition-colors duration-100 ${
                        isActive ? 'bg-action-tint text-ink-1' : 'text-ink-2 hover:bg-surface-3 hover:text-ink-1'
                      }`
                    }
                  >
                    <i.icon className="size-4 shrink-0" strokeWidth={1.75} aria-hidden />
                    <span className="flex-1 truncate">{tr(i.label)}</span>
                  </NavLink>
                ))}
              </div>
            )
          })}
        </div>
      </nav>

      <header className="sticky top-0 z-10 flex h-12 items-center gap-2 border-b border-line-1 bg-surface-1 px-4 lg:px-6">
        <Button id="menu-button" variant="ghost" className="-ml-2 lg:hidden" onClick={() => setMenu(!menu)} aria-label={tr('Menu')} aria-expanded={menu} aria-controls="main-nav">
          <Menu aria-hidden />
        </Button>
        <div className="min-w-0 flex-1 truncate font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-ink-2">{current && group && `${tr(group)} / ${tr(current.label)}`}</div>
        <div className="flex shrink-0 items-center gap-2 sm:gap-4">
          <span className="flex items-center gap-2 text-xs text-ink-2" title={ready.detail}>
            <StatusDot ok={ready.ok} />
            <span className="sr-only sm:not-sr-only">{ready.ok ? tr('Operational') : ready.ok === null ? tr('Checking') : tr('Degraded')}</span>
          </span>
          {/* On a phone the same two choices are on the Settings page. */}
          <div className="hidden sm:block"><PrefButtons /></div>
          <div className="h-5 w-px bg-line-1" />
          <span className="font-medium">{user.username}</span>
          <Badge tone="action" plain>{ROLE_LABEL[user.role]}</Badge>
          <Button variant="ghost" onClick={logout} aria-label={tr('Log out')}>
            <LogOut className="size-4" aria-hidden />
          </Button>
        </div>
      </header>

      <main className="p-4 lg:p-6">
        <div className="mx-auto max-w-7xl">
          {current && !mayOpen(current, user.role) ? (
            <EmptyState
              title={tr('Your role cannot open this page')}
              hint={tr('You are signed in as {name} ({role}). An admin can change your role.', { name: user.username, role: ROLE_LABEL[user.role] })}
              action={<Link to="/" className="text-action-text hover:underline">{tr('Overview')}</Link>}
            />
          ) : (
            <Outlet />
          )}
        </div>
      </main>
    </div>
  )
}
