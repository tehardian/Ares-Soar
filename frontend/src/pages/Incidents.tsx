import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { ChevronDown, Plus } from 'lucide-react'
import { api } from '../api'
import { tr, trServer } from '../i18n'
import { useAuth } from '../auth'
import { Badge, Button, Card, EmptyState, Heads, Loading, PageHeader, SeverityMark, field, table, ErrorNote } from '../ui'
import type { AutoIncidentState } from './AutoIncidents'
import { SEVERITIES, STATUSES, STATUS_TONE, incNo, qs, when, type Incident, type Page, type Severity } from '../soc'

export function Incidents() {
  const { user } = useAuth()
  const canWrite = user?.role !== 'read_only'
  const [filters, setFilters] = useState({ status: '', severity: '', assignee: '', q: '' })
  const [rows, setRows] = useState<Incident[]>([])
  const [next, setNext] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState('')
  const [creating, setCreating] = useState(false)
  const [limited, setLimited] = useState(0)

  useEffect(() => {
    if (canWrite) api<AutoIncidentState>('/api/settings/auto-incidents').then((a) => setLimited(a.limited_last_hour)).catch(() => {})
  }, [canWrite])

  const load = useCallback(
    async (before: string | null) => {
      try {
        const p = await api<Page<Incident>>(`/api/incidents${qs({ ...filters, before })}`)
        setRows((r) => (before ? [...r, ...p.items] : p.items))
        setNext(p.next_before)
        setError('')
      } catch (e) {
        setError((e as Error).message)
      } finally {
        setLoaded(true)
      }
    },
    [filters],
  )

  useEffect(() => {
    const t = setTimeout(() => load(null), 250) // debounce typing in the search box
    return () => clearTimeout(t)
  }, [load])

  const set = (k: keyof typeof filters) => (e: { target: { value: string } }) => setFilters((f) => ({ ...f, [k]: e.target.value }))

  return (
    <div>
      <PageHeader
        title={tr('Incidents')}
        subtitle={tr('Track, triage and resolve security incidents')}
        actions={canWrite && (
          <Button variant="primary" disabled={creating} onClick={() => setCreating(true)}>
            <Plus className="size-4" aria-hidden /> {tr('New incident')}
          </Button>
        )}
      />
      {creating && <CreateIncident onDone={() => { setCreating(false); load(null) }} />}
      {limited > 0 && (
        <p role="status" className="mb-4 rounded-1 bg-sev-medium-tint px-3 py-2 text-xs text-sev-medium">
          {tr('Hourly limit reached: {n} alerts of the last hour got no incident. They are marked in Live Monitoring.', { n: limited })}
        </p>
      )}
      <Card>
        <div className="mb-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <input className={field} placeholder={tr('Search title…')} value={filters.q} onChange={set('q')} aria-label={tr('Search')} />
          <select className={field} value={filters.status} onChange={set('status')} aria-label={tr('Status')}>
            <option value="">{tr('All statuses')}</option>
            {STATUSES.map((s) => <option key={s} value={s}>{trServer(s)}</option>)}
          </select>
          <select className={field} value={filters.severity} onChange={set('severity')} aria-label={tr('Severity')}>
            <option value="">{tr('All severities')}</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{trServer(s)}</option>)}
          </select>
          <select className={field} value={filters.assignee} onChange={set('assignee')} aria-label={tr('Assignee')}>
            <option value="">{tr('Anyone')}</option>
            <option value="me">{tr('Assigned to me')}</option>
            <option value="none">{tr('Unassigned')}</option>
          </select>
        </div>
        {error && <ErrorNote>{error}</ErrorNote>}
        {!loaded && <Loading />}
        {loaded && !error && rows.length === 0 && (
          <EmptyState title={tr('No incidents')} hint={canWrite ? tr('Create one, or raise one from Live Monitoring.') : undefined} />
        )}
        {rows.length > 0 && (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead>
                <tr>
                  <Heads cols={['ID', 'Title', 'Severity', 'Status', 'Assignee', 'Created']} />
                </tr>
              </thead>
              <tbody>
                {rows.map((i) => (
                  <tr key={i.id} className={table.tr}>
                    <td className={`${table.td} font-mono text-xs text-ink-2`}>{incNo(i.number)}</td>
                    <td className={table.td}>
                      <Link to={`/incidents/${i.id}`} className="font-medium text-ink-1 hover:text-action-text">{i.title}</Link>
                      {!i.created_by && <> <Badge plain>{tr('automatic')}</Badge></>}
                    </td>
                    <td className={table.td}><SeverityMark level={i.severity} /></td>
                    <td className={table.td}><Badge tone={STATUS_TONE[i.status]}>{trServer(i.status)}</Badge></td>
                    <td className={`${table.td} text-ink-2`}>{i.assignee_username ?? '—'}</td>
                    <td className={`${table.td} whitespace-nowrap text-ink-2 tabular-nums`}>{when(i.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {next && (
          <div className="mt-4 flex justify-center">
            <Button onClick={() => load(next)}><ChevronDown className="size-4" aria-hidden /> {tr('Load older')}</Button>
          </div>
        )}
      </Card>
    </div>
  )
}

/** Inline create form; also used by Live Monitoring with pre-selected events. */
export function CreateIncident({ onDone, eventIds = [] }: { onDone: (id?: string) => void; eventIds?: string[] }) {
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [severity, setSeverity] = useState<Severity>('medium')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    try {
      const inc = await api<Incident>('/api/incidents', {
        method: 'POST',
        body: JSON.stringify({ title, description, severity, event_ids: eventIds }),
      })
      onDone(inc.id)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title={eventIds.length ? tr(eventIds.length === 1 ? 'New incident from {n} event' : 'New incident from {n} events', { n: eventIds.length }) : tr('New incident')} className="mb-4">
      <form onSubmit={submit} className="grid gap-3 sm:grid-cols-[1fr_10rem]">
        <input className={field} placeholder={tr('Title')} value={title} onChange={(e) => setTitle(e.target.value)} required maxLength={300} aria-label={tr('Title')} />
        <select className={field} value={severity} onChange={(e) => setSeverity(e.target.value as Severity)} aria-label={tr('Severity')}>
          {SEVERITIES.map((s) => <option key={s} value={s}>{trServer(s)}</option>)}
        </select>
        <textarea className={`${field} sm:col-span-2`} rows={3} placeholder={tr('Description (optional)')} value={description} onChange={(e) => setDescription(e.target.value)} aria-label={tr('Description')} />
        {error && <ErrorNote className="sm:col-span-2">{error}</ErrorNote>}
        <div className="flex gap-2 sm:col-span-2">
          <Button variant="primary" type="submit" disabled={busy}>{tr('Create')}</Button>
          <Button type="button" variant="ghost" onClick={() => onDone()}>{tr('Cancel')}</Button>
        </div>
      </form>
    </Card>
  )
}
