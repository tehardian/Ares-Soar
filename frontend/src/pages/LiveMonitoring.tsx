import { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ChevronDown, Siren } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../auth'
import { Button, Card, EmptyState, Loading, PageHeader, SeverityMark, field, table, ErrorNote } from '../ui'
import { qs, when, type EventRow, type Page } from '../soc'
import { CreateIncident } from './Incidents'

const POLL_MS = 10_000

export function LiveMonitoring() {
  const { user } = useAuth()
  const nav = useNavigate()
  const canWrite = user?.role !== 'read_only'
  const [source, setSource] = useState('')
  const [severity, setSeverity] = useState('')
  const [rows, setRows] = useState<EventRow[]>([])
  const [next, setNext] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState('')
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [creating, setCreating] = useState(false)
  const viewingOlder = useRef(false)

  const load = useCallback(
    async (before: string | null) => {
      try {
        const p = await api<Page<EventRow>>(`/api/events${qs({ source, severity, before })}`)
        viewingOlder.current = before !== null
        setRows((r) => (before ? [...r, ...p.items] : p.items))
        setNext(p.next_before)
        setError('')
      } catch (e) {
        setError((e as Error).message)
      } finally {
        setLoaded(true)
      }
    },
    [source, severity],
  )

  // Polls the newest page; pauses while older pages are loaded so they are not wiped.
  // shortcut: polling instead of WebSocket push, upgrade when event volume makes 10s too slow.
  useEffect(() => {
    load(null)
    const t = setInterval(() => viewingOlder.current || load(null), POLL_MS)
    return () => clearInterval(t)
  }, [load])

  const toggle = (id: string) =>
    setPicked((p) => {
      const n = new Set(p)
      if (n.has(id)) n.delete(id)
      else n.add(id)
      return n
    })

  return (
    <div>
      <PageHeader
        title="Live Monitoring"
        subtitle={`Normalized security events · refreshes every ${POLL_MS / 1000}s`}
        actions={canWrite && (
          <Button
            variant="primary" disabled={picked.size === 0 || creating} onClick={() => setCreating(true)}
            title={picked.size === 0 ? 'Select events in the table first' : undefined}
          >
            <Siren className="size-4" aria-hidden /> Create incident ({picked.size})
          </Button>
        )}
      />
      {creating && (
        <CreateIncident
          eventIds={[...picked]}
          onDone={(id) => {
            setCreating(false)
            if (id) nav(`/incidents/${id}`)
          }}
        />
      )}
      <Card>
        <div className="mb-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <input className={field} placeholder="Source (e.g. wazuh)" value={source} onChange={(e) => setSource(e.target.value.trim())} aria-label="Source" />
          <select className={field} value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
            <option value="">All severities</option>
            {['info', 'low', 'medium', 'high', 'critical'].map((s) => <option key={s}>{s}</option>)}
          </select>
        </div>
        {error && <ErrorNote>{error}</ErrorNote>}
        {!loaded && <Loading />}
        {loaded && !error && rows.length === 0 && (
          <EmptyState title="No events received" hint="Events arrive here once Wazuh is connected (see Integrations) or a client posts to /api/events." />
        )}
        {rows.length > 0 && (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead>
                <tr>
                  {canWrite && <th className={table.th}><span className="sr-only">Select</span></th>}
                  {['Received', 'Source', 'Severity', 'Category', 'Title', 'Host', 'Src IP', 'User'].map((h) => <th key={h} className={table.th}>{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {rows.map((e) => (
                  <tr key={e.id} className={table.tr}>
                    {canWrite && (
                      <td className={table.td}>
                        <input type="checkbox" checked={picked.has(e.id)} onChange={() => toggle(e.id)} aria-label={`Select ${e.title}`} />
                      </td>
                    )}
                    <td className={`${table.td} whitespace-nowrap text-ink-2 tabular-nums`}>{when(e.received_at)}</td>
                    <td className={`${table.td} font-mono text-xs`}>{e.source}</td>
                    <td className={table.td}><SeverityMark level={e.severity} /></td>
                    <td className={`${table.td} text-ink-2`}>{e.category}</td>
                    <td className={`${table.td} max-w-2xs truncate`} title={e.title}>{e.title}</td>
                    <td className={`${table.td} whitespace-nowrap text-ink-2`}>{e.host ?? '—'}</td>
                    <td className={`${table.td} font-mono text-xs text-ink-2`}>{e.src_ip ?? '—'}</td>
                    <td className={`${table.td} text-ink-2`}>{e.username ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {next && (
          <div className="mt-4 flex justify-center">
            <Button onClick={() => load(next)}><ChevronDown className="size-4" aria-hidden /> Load older</Button>
          </div>
        )}
      </Card>
    </div>
  )
}
