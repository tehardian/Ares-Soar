import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Gauge, HeartPulse, LayoutDashboard, Plug, Siren, Timer } from 'lucide-react'
import { api } from '../api'
import { useReady } from '../Layout'
import { Badge, Card, EmptyState, PageHeader, StatusDot } from '../ui'
import { INTEGRATION_LABEL, SEVERITIES, SEV_TONE, type Integration, type Severity } from '../soc'

const view = (to: string) => <Link to={to} className="text-xs text-accent hover:underline">View</Link>

export function Overview() {
  const ready = useReady()
  const [integrations, setIntegrations] = useState<Integration[] | null>(null)
  const [error, setError] = useState('')
  const [open, setOpen] = useState<Record<Severity, number> | null>(null)
  const [events24h, setEvents24h] = useState<number | null>(null)

  useEffect(() => {
    api<Integration[]>('/api/integrations').then(setIntegrations).catch((e) => setError(e.message))
    api<{ open_by_severity: Record<Severity, number> }>('/api/incidents/stats')
      .then((s) => setOpen(s.open_by_severity))
      .catch(() => setOpen(null))
    api<{ last_24h: number }>('/api/events/stats')
      .then((s) => setEvents24h(s.last_24h))
      .catch(() => setEvents24h(null))
  }, [])
  const openTotal = open && SEVERITIES.reduce((n, s) => n + open[s], 0)

  return (
    <div className="space-y-6">
      <PageHeader title="Overview" subtitle="Platform status at a glance" icon={LayoutDashboard} />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Card title="Readiness" icon={HeartPulse}>
          <div className="flex items-center gap-3">
            <StatusDot ok={ready.ok} />
            <span className="font-medium">{ready.detail}</span>
          </div>
        </Card>
        <Card title="Open incidents" icon={Siren} action={view('/incidents')}>
          <p className="text-2xl font-semibold tabular-nums">{openTotal ?? '—'}</p>
          {open && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {SEVERITIES.map((s) => <Badge key={s} tone={SEV_TONE[s]}>{open[s]} {s}</Badge>)}
            </div>
          )}
        </Card>
        <Card title="Events received (24h)" icon={Gauge} action={view('/live')}>
          <p className="text-2xl font-semibold tabular-nums">{events24h ?? '—'}</p>
          <p className="mt-1 text-xs text-muted">All sources, including Wazuh</p>
        </Card>
        {/* No fabricated numbers: this tile says when its data arrives. */}
        <Card title="MTTD / MTTR" icon={Timer}>
          <p className="text-2xl font-semibold text-line">—</p>
          <p className="mt-1 text-xs text-muted">No data yet · available after Phase 7</p>
        </Card>
      </div>

      <Card title="Integrations" icon={Plug} action={view('/integrations')}>
        {error && <p className="text-danger">{error}</p>}
        {integrations?.length === 0 && <EmptyState icon={Plug} title="No integrations defined" />}
        {integrations && integrations.length > 0 && (
          <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {integrations.map((i) => (
              <li key={i.name} className="flex items-center justify-between rounded-lg border border-line bg-panel-2/50 px-3 py-2.5">
                <span className="font-medium">{INTEGRATION_LABEL[i.name] ?? i.name}</span>
                <Badge tone={i.status === 'configured' ? 'cyan' : 'grey'}>{i.status.replace('_', ' ')}</Badge>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  )
}
