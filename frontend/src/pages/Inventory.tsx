import { useEffect, useState } from 'react'
import { api } from '../api'
import { Badge, Card, DryRun, EmptyState, Loading, PageHeader, SeverityMark, table, type SeverityLevel } from '../ui'
import { incNo, when } from '../soc'

function useList<T>(path: string, key: string) {
  const [items, setItems] = useState<T[] | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    api<Record<string, T[]>>(path).then((r) => setItems(r[key])).catch((e) => setError(e.message))
  }, [path, key])
  return { items, error }
}

function Head({ cols }: { cols: string[] }) {
  return <thead><tr>{cols.map((h) => <th key={h} className={table.th}>{h}</th>)}</tr></thead>
}

type Host = { host: string; events: number; incidents: number; sources: string[]; worst_severity: SeverityLevel; first_seen: string; last_seen: string }

export function Agents() {
  const { items, error } = useList<Host>('/api/inventory/hosts', 'items')
  return (
    <div className="space-y-4">
      <PageHeader title="Agents" subtitle="Hosts that reported events, derived from ingested data" />
      {error && <p role="alert" className="text-state-fail">{error}</p>}
      <Card flush>
        {!items ? (
          !error && <Loading />
        ) : items.length === 0 ? (
          <EmptyState title="No hosts seen yet" hint="Hosts appear when an ingested event names one." />
        ) : (
          <div className={table.flush}>
            <table className={table.table}>
              <Head cols={['Host', 'Worst severity', 'Events', 'Incidents', 'Sources', 'First seen (UTC)', 'Last seen (UTC)']} />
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
      <PageHeader title="Network Monitoring" subtitle="IP addresses seen in ingested events" />
      {error && <p role="alert" className="text-state-fail">{error}</p>}
      <Card flush>
        {!items ? (
          !error && <Loading />
        ) : items.length === 0 ? (
          <EmptyState title="No IP addresses seen yet" hint="Addresses appear when an ingested event carries a source or destination IP." />
        ) : (
          <div className={table.flush}>
            <table className={table.table}>
              <Head cols={['IP', 'As source', 'As destination', 'Hosts', 'Last seen (UTC)', 'Blocklist']} />
              <tbody>
                {items.map((i) => (
                  <tr key={i.ip} className={table.tr}>
                    <td className={`${table.td} ${table.mono}`}>{i.ip}</td>
                    <td className={`${table.td} ${table.mono}`}>{i.as_source}</td>
                    <td className={`${table.td} ${table.mono}`}>{i.as_destination}</td>
                    <td className={`${table.td} ${table.mono}`}>{i.hosts}</td>
                    <td className={`${table.td} ${table.mono} text-ink-2`}>{when(i.last_seen)}</td>
                    <td className={table.td}>{i.blocked_dry_run ? <span className="inline-flex items-center gap-2"><DryRun /> blocked</span> : <span className="text-ink-3">—</span>}</td>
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
const COL = [16, 340, 640]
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
  const height = Math.max(incidents.size, hosts.size, ips.size) * ROW + 24
  const y = (n: number) => 28 + n * ROW
  const shared = (key: string) => [...links].filter((l) => l.endsWith(`|${key}`)).length > 1

  return (
    <div className="space-y-4">
      <PageHeader title="Attack Graph" subtitle="Unclosed incidents linked to the hosts and IPs of their events" />
      {error && <p role="alert" className="text-state-fail">{error}</p>}
      <Card title="Relationships" action={<span className="text-xs text-ink-3">A shared node is correlation, not proof.</span>}>
        {!edges ? (
          !error && <Loading />
        ) : edges.length === 0 ? (
          <EmptyState title="Nothing to graph yet" hint="Link events to an open incident to see its hosts and IPs here." />
        ) : (
          <div className="overflow-x-auto">
            <svg width={COL[2] + 220} height={height} className="font-mono text-[11px]" role="img" aria-label="Incident, host and IP relationships">
              {['INCIDENT', 'HOST', 'IP'].map((t, i) => <text key={t} x={COL[i]} y={12} fill="var(--color-ink-3)">{t}</text>)}
              {[...links].map((l) => {
                const [a, b] = l.split('|').map((k) => pos.get(k)!)
                return <line key={l} x1={a[0] + (a[0] === COL[0] ? 290 : 200)} y1={y(a[1]) - 4} x2={b[0] - 6} y2={y(b[1]) - 4} stroke="var(--color-line-2)" />
              })}
              {[...incidents.values()].map((e) => {
                const [x, n] = pos.get(`i:${e.incident_id}`)!
                return (
                  <a key={e.incident_id} href={`/incidents/${e.incident_id}`}>
                    <rect x={x} y={y(n) - 12} width={4} height={14} fill={SEV_COLOR[e.severity]} />
                    <text x={x + 10} y={y(n)} fill="var(--color-action-text)">{incNo(e.number)} {e.title.slice(0, 30)}</text>
                  </a>
                )
              })}
              {[...hosts].map((h) => {
                const [x, n] = pos.get(`h:${h}`)!
                return <text key={h} x={x} y={y(n)} fill={shared(`h:${h}`) ? 'var(--color-signal)' : 'var(--color-ink-1)'}>{h}</text>
              })}
              {[...ips].map((p) => {
                const [x, n] = pos.get(`p:${p}`)!
                return <text key={p} x={x} y={y(n)} fill={shared(`p:${p}`) ? 'var(--color-signal)' : 'var(--color-ink-1)'}>{p}</text>
              })}
            </svg>
            <p className="mt-2 text-xs text-ink-3"><Badge tone="signal" plain>cyan</Badge> host or IP reached from more than one place.</p>
          </div>
        )}
      </Card>
    </div>
  )
}
