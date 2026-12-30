import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { tr } from '../i18n'
import { Badge, Card, DryRun, EmptyState, Heads, Loading, PageHeader, SeverityMark, table, type SeverityLevel, ErrorNote } from '../ui'
import { incNo, when } from '../soc'

function useList<T>(path: string, key: string) {
  const [items, setItems] = useState<T[] | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    api<Record<string, T[]>>(path).then((r) => setItems(r[key])).catch((e) => setError(e.message))
  }, [path, key])
  return { items, error }
}

type Host = { host: string; events: number; incidents: number; sources: string[]; worst_severity: SeverityLevel; first_seen: string; last_seen: string }

export function Agents() {
  const { items, error } = useList<Host>('/api/inventory/hosts', 'items')
  return (
    <div className="space-y-4">
      <PageHeader title={tr('Agents')} subtitle={tr('Hosts that reported events, derived from ingested data')} />
      {error && <ErrorNote>{error}</ErrorNote>}
      <Card flush>
        {!items ? (
          !error && <Loading />
        ) : items.length === 0 ? (
          <EmptyState title={tr('No hosts seen yet')} hint={tr('Hosts appear when an ingested event names one.')} />
        ) : (
          <div className={table.flush}>
            <table className={table.table}>
              <thead><tr><Heads cols={['Host', 'Worst severity', 'Events', 'Incidents', 'Sources', 'First seen (UTC)', 'Last seen (UTC)']} /></tr></thead>
              <tbody>
                {items.map((h) => (
                  <tr key={h.host} className={table.tr}>
                    <td className={`${table.td} ${table.mono}`}>{h.host}</td>
                    <td className={table.td}><SeverityMark level={h.worst_severity} /></td>
                    <td className={`${table.td} ${table.mono}`}>{h.events}</td>
                    <td className={`${table.td} ${table.mono}`}>{h.incidents}</td>
                    <td className={`${table.td} ${table.mono}`}>{h.sources.join(', ')}</td>
                    <td className={`${table.td} ${table.mono} text-ink-2`}>{when(h.first_seen)}</td>
                    <td className={`${table.td} ${table.mono} text-ink-2`}>{when(h.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

type Ip = { ip: string; as_source: number; as_destination: number; hosts: number; last_seen: string; blocked_dry_run: boolean }

export function NetworkMonitoring() {
  const { items, error } = useList<Ip>('/api/inventory/ips', 'items')
  return (
    <div className="space-y-4">
      <PageHeader title={tr('Network Monitoring')} subtitle={tr('IP addresses seen in ingested events')} />
      {error && <ErrorNote>{error}</ErrorNote>}
      <Card flush>
        {!items ? (
          !error && <Loading />
        ) : items.length === 0 ? (
          <EmptyState title={tr('No IP addresses seen yet')} hint={tr('Addresses appear when an ingested event carries a source or destination IP.')} />
        ) : (
          <div className={table.flush}>
            <table className={table.table}>
              <thead><tr><Heads cols={['IP', 'As source', 'As destination', 'Hosts', 'Last seen (UTC)', 'Blocklist']} /></tr></thead>
              <tbody>
                {items.map((i) => (
                  <tr key={i.ip} className={table.tr}>
                    <td className={`${table.td} ${table.mono}`}>{i.ip}</td>
                    <td className={`${table.td} ${table.mono}`}>{i.as_source}</td>
                    <td className={`${table.td} ${table.mono}`}>{i.as_destination}</td>
                    <td className={`${table.td} ${table.mono}`}>{i.hosts}</td>
                    <td className={`${table.td} ${table.mono} text-ink-2`}>{when(i.last_seen)}</td>
                    <td className={table.td}>{i.blocked_dry_run ? <span className="inline-flex items-center gap-2"><DryRun /> {tr('blocked')}</span> : <span className="text-ink-3">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

type Edge = { incident_id: string; number: number; title: string; severity: SeverityLevel; host: string | null; src_ip: string | null; dst_ip: string | null }

const ROW = 30
const COL = [16, 340, 680]
const CHAR = 6.6 // advance of the 11px mono font, so a line can start where its label ends
const cut = (s: string, max: number) => (s.length > max ? `${s.slice(0, max - 1)}…` : s)
const SEV_COLOR: Record<string, string> = { critical: 'var(--color-sev-critical)', high: 'var(--color-sev-high)', medium: 'var(--color-sev-medium)', low: 'var(--color-sev-low)' }

/** Incident → host → IP in three columns. A host or IP shared by several incidents is where they correlate. */
export function AttackGraph() {
  const { items: edges, error } = useList<Edge>('/api/graph', 'edges')
  const incidents = new Map<string, Edge>()
  const hosts = new Set<string>()
  const ips = new Set<string>()
  const links = new Set<string>()
  for (const e of edges ?? []) {
    incidents.set(e.incident_id, e)
    if (e.host) {
      hosts.add(e.host)
      links.add(`i:${e.incident_id}|h:${e.host}`)
    }
    for (const ip of [e.src_ip, e.dst_ip]) {
      if (!ip) continue
      ips.add(ip)
      links.add(e.host ? `h:${e.host}|p:${ip}` : `i:${e.incident_id}|p:${ip}`)
    }
  }
  const pos = new Map<string, [number, number]>()
  ;[...incidents.keys()].forEach((id, n) => pos.set(`i:${id}`, [COL[0], n]))
  ;[...hosts].forEach((h, n) => pos.set(`h:${h}`, [COL[1], n]))
  ;[...ips].forEach((p, n) => pos.set(`p:${p}`, [COL[2], n]))
  const height = Math.max(incidents.size, hosts.size, ips.size) * ROW + 32
  const y = (n: number) => 36 + n * ROW
  const incidentText = (e: Edge) => cut(`${incNo(e.number)} ${e.title}`, 40)
  const hostText = (h: string) => cut(h, 44)
  /** Where the label of an incident or host node ends. */
  const end = (key: string) => {
    const id = key.slice(2)
    return key.startsWith('i:') ? COL[0] + 10 + incidentText(incidents.get(id)!).length * CHAR : COL[1] + hostText(id).length * CHAR
  }
  const shared = (key: string) => [...links].filter((l) => l.endsWith(`|${key}`)).length > 1

  return (
    <div className="space-y-4">
      <PageHeader title={tr('Attack Graph')} subtitle={tr('Unclosed incidents linked to the hosts and IPs of their events')} />
      {error && <ErrorNote>{error}</ErrorNote>}
      <Card title={tr('Relationships')} action={<span className="text-xs text-ink-3">{tr('A shared node is correlation, not proof.')}</span>}>
        {!edges ? (
          !error && <Loading />
        ) : edges.length === 0 ? (
          <EmptyState title={tr('Nothing to graph yet')} hint={tr('Link events to an open incident to see its hosts and IPs here.')} />
        ) : (
          <div className="overflow-x-auto">
            <svg width={COL[2] + 270} height={height} className="font-mono text-[11px]" role="group" aria-label={tr('Incident, host and IP relationships')}>
              {[tr('INCIDENT'), tr('HOST'), 'IP'].map((t, i) => <text key={t} x={COL[i]} y={12} fill="var(--color-ink-3)">{t}</text>)}
              {[...links].map((l) => {
                const [from, to] = l.split('|')
                const [a, b] = [pos.get(from)!, pos.get(to)!]
                return <line key={l} x1={end(from) + 6} y1={y(a[1]) - 4} x2={b[0] - 6} y2={y(b[1]) - 4} stroke="var(--color-line-2)" />
              })}
              {[...incidents.values()].map((e) => {
                const [x, n] = pos.get(`i:${e.incident_id}`)!
                return (
                  <Link key={e.incident_id} to={`/incidents/${e.incident_id}`}>
                    <title>{`${incNo(e.number)} ${e.title}`}</title>
                    <rect x={x} y={y(n) - 12} width={4} height={14} fill={SEV_COLOR[e.severity]} />
                    <text x={x + 10} y={y(n)} fill="var(--color-action-text)">{incidentText(e)}</text>
                  </Link>
                )
              })}
              {[...hosts].map((h) => {
                const [x, n] = pos.get(`h:${h}`)!
                return <text key={h} x={x} y={y(n)} fill={shared(`h:${h}`) ? 'var(--color-signal)' : 'var(--color-ink-1)'}><title>{h}</title>{hostText(h)}</text>
              })}
              {[...ips].map((p) => {
                const [x, n] = pos.get(`p:${p}`)!
                return <text key={p} x={x} y={y(n)} fill={shared(`p:${p}`) ? 'var(--color-signal)' : 'var(--color-ink-1)'}>{p}</text>
              })}
            </svg>
            <p className="mt-2 text-xs text-ink-3"><Badge tone="signal" plain>{tr('cyan')}</Badge> {tr('host or IP reached from more than one place.')}</p>
          </div>
        )}
      </Card>
    </div>
  )
}
