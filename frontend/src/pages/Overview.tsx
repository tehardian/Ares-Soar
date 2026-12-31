import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { tr, trServer, trState } from '../i18n'
import { useAuth } from '../auth'
import { useReady } from '../Layout'
import { Badge, Card, EmptyState, Loading, Metric, PageHeader, SeverityMark, StatusDot, ErrorNote } from '../ui'
import { INTEGRATION_LABEL, SEVERITIES, dur, type Integration, type Measure, type Metrics, type Severity } from '../soc'

const show = (m: Measure) => (m.value === null ? null : dur(m.value))

const pct = (m: Measure) => (m.value === null ? null : `${Math.round(m.value * 100)}%`)
const of = (label: string, m: Measure, unit: string) =>
  m.value === null ? `${label} · ${trServer(m.reason ?? '')}` : tr('{label} · measured over {n} {unit}', { label, n: m.n, unit })
const src = (label: string, m: Measure) => of(label, m, m.n === 1 ? tr('incident') : tr('incidents'))

const view = (to: string) => <Link to={to} className="text-xs text-action-text hover:underline">{tr('View')}</Link>

/** Why a value is missing: undefined = still loading, null = the request failed. */
const missing = (v: null | undefined) => (v === undefined ? tr('Loading…') : tr('Unavailable · request failed'))

export function Overview() {
  const ready = useReady()
  const staff = useAuth().user?.role !== 'read_only'
  const [integrations, setIntegrations] = useState<Integration[] | null>(null)
  const [error, setError] = useState('')
  const [open, setOpen] = useState<Record<Severity, number> | null>()
  const [events24h, setEvents24h] = useState<number | null>()
  const [metrics, setMetrics] = useState<Metrics | null>()

  useEffect(() => {
    if (staff) api<Integration[]>('/api/integrations').then(setIntegrations).catch((e) => setError(e.message))
    api<{ open_by_severity: Record<Severity, number> }>('/api/incidents/stats')
      .then((s) => setOpen(s.open_by_severity))
      .catch(() => setOpen(null))
    api<Metrics>('/api/metrics').then(setMetrics).catch(() => setMetrics(null))
    api<{ last_24h: number }>('/api/events/stats')
      .then((s) => setEvents24h(s.last_24h))
      .catch(() => setEvents24h(null))
  }, [staff])
  const openTotal = open && SEVERITIES.reduce((n, s) => n + open[s], 0)

  return (
    <div className="space-y-6">
      <PageHeader title={tr('Overview')} subtitle={tr('Platform status at a glance')} />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Card title={tr('Readiness')}>
          <div className="flex items-center gap-3">
            <StatusDot ok={ready.ok} />
            <span className="font-medium">{ready.detail}</span>
          </div>
        </Card>
        <Card title={tr('Open incidents')} action={view('/incidents')}>
          <Metric value={openTotal ?? null} source={open ? tr('Measured · incidents not resolved or closed') : missing(open)} />
          {open && (
            <div className="mt-3 flex flex-wrap gap-x-4 gap-y-2">
              {SEVERITIES.map((s) => <SeverityMark key={s} level={s}>{open[s]} {trServer(s)}</SeverityMark>)}
            </div>
          )}
        </Card>
        <Card title={tr('Events received (24h)')} action={view('/live')}>
          <Metric value={events24h ?? null} source={events24h == null ? missing(events24h) : tr('Measured · all sources, including Wazuh')} />
        </Card>
        {/* No fabricated numbers: each value names its sample size, or why there is none. */}
        <Card title="MTTD / MTTR">
          <div className="grid grid-cols-2 gap-4">
            <Metric value={metrics ? show(metrics.mttd_seconds) : null} source={metrics ? src('MTTD', metrics.mttd_seconds) : missing(metrics)} />
            <Metric value={metrics ? show(metrics.mttr_seconds) : null} source={metrics ? src('MTTR', metrics.mttr_seconds) : missing(metrics)} />
          </div>
          {!!metrics?.mttd_auto_seconds.n && (
            <p className="mt-2 text-xs text-ink-2">
              {src(tr('MTTD of automatic incidents: {time}', { time: show(metrics.mttd_auto_seconds) ?? '—' }), metrics.mttd_auto_seconds)}
            </p>
          )}
        </Card>
        <Card title={tr('Response quality')} className="sm:col-span-2 xl:col-span-4">
          <div className="grid gap-4 sm:grid-cols-3">
            <Metric value={metrics ? pct(metrics.response_success_rate) : null} source={metrics ? of(tr('Response success'), metrics.response_success_rate, tr('executed actions')) : missing(metrics)} />
            <Metric value={metrics ? pct(metrics.rollback_success_rate) : null} source={metrics ? of(tr('Rollback success'), metrics.rollback_success_rate, tr('rollbacks')) : missing(metrics)} />
            <Metric value={metrics ? pct(metrics.false_positive_rate) : null} source={metrics ? of(tr('False positives'), metrics.false_positive_rate, tr('dispositioned incidents')) : missing(metrics)} />
          </div>
        </Card>
      </div>

      {staff && <Card title={tr('Integrations')} action={view('/integrations')}>
        {error && <ErrorNote>{error}</ErrorNote>}
        {!integrations && !error && <Loading />}
        {integrations?.length === 0 && <EmptyState title={tr('No integrations defined')} />}
        {integrations && integrations.length > 0 && (
          <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {integrations.map((i) => (
              <li key={i.name} className="flex items-center justify-between rounded-1 border border-line-1 bg-surface-2 px-3 py-2">
                <span className="font-medium">{INTEGRATION_LABEL[i.name] ?? i.name}</span>
                <Badge tone={i.status === 'configured' ? 'signal' : 'neutral'}>{trState(i.status)}</Badge>
              </li>
            ))}
          </ul>
        )}
      </Card>}
    </div>
  )
}
