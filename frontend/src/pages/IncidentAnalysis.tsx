import { useCallback, useEffect, useState } from 'react'
import { Crosshair, Gauge, Link2, Radar, Sparkles } from 'lucide-react'
import { api } from '../api'
import { Badge, Button, Card, EmptyState, table } from '../ui'
import { SEV_TONE, when, type Analysis } from '../soc'
import { IntelTable } from './ThreatIntel'

const FACTOR: Record<string, string> = {
  severity: 'Severity', confidence: 'Analyst confidence', threat_intel: 'Threat intel',
  attack: 'ATT&CK', linked_events: 'Linked events', asset_criticality: 'Asset criticality',
}

/** Risk, ATT&CK, threat intel and related events for one incident. `version` changes trigger a reload. */
export function IncidentAnalysis({ id, canWrite, version, onChanged }: { id: string; canWrite: boolean; version: unknown; onChanged: () => void }) {
  const [a, setA] = useState<Analysis | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [allRelated, setAllRelated] = useState(false)

  const load = useCallback(() => {
    api<Analysis>(`/api/incidents/${id}/analysis`).then(setA).catch((e) => setError(e.message))
  }, [id])
  useEffect(load, [load, version])

  async function act(fn: () => Promise<unknown>) {
    setBusy(true)
    setError('')
    try {
      await fn()
      onChanged()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  if (!a) return error ? <p role="alert" className="text-danger">{error}</p> : null

  return (
    <>
      {error && <p role="alert" className="text-danger">{error}</p>}
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Risk score" icon={Gauge}>
          <div className="mb-3 flex items-baseline gap-3">
            <span className="text-3xl font-semibold tabular-nums">{a.risk.score}</span>
            <Badge tone={SEV_TONE[a.risk.level]}>{a.risk.level}</Badge>
            <span className="text-xs text-muted">out of 100 · sum of the factors below</span>
          </div>
          <ul className="space-y-1.5">
            {a.risk.factors.map((f) => (
              <li key={f.factor} className={`flex items-start justify-between gap-3 ${f.available ? '' : 'text-muted'}`}>
                <span><span className="font-medium">{FACTOR[f.factor] ?? f.factor}</span> <span className="text-muted">— {f.reason}</span></span>
                <span className="font-mono tabular-nums">{f.available ? (f.points > 0 ? `+${f.points}` : f.points) : 'n/a'}</span>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="MITRE ATT&CK" icon={Crosshair}>
          {a.attack.techniques.length === 0 ? (
            <EmptyState icon={Crosshair} title="No techniques mapped" hint="Mapped from Wazuh rule metadata on linked events." />
          ) : (
            <>
              <ul className="space-y-1.5">
                {a.attack.techniques.map((t) => (
                  <li key={t.id} className="flex items-center justify-between gap-3">
                    <a href={`https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/`} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                      <span className="font-mono">{t.id}</span> {t.name}
                    </a>
                    <span className="text-xs text-muted">{t.events} event(s)</span>
                  </li>
                ))}
              </ul>
              <div className="mt-3 flex flex-wrap gap-1.5">{a.attack.tactics.map((t) => <Badge key={t} tone="blue">{t}</Badge>)}</div>
            </>
          )}
        </Card>
      </div>

      <Card
        title="Threat intel"
        icon={Radar}
        action={canWrite && a.indicators.length > 0 && (
          <Button disabled={busy} onClick={() => act(() => api(`/api/incidents/${id}/enrich`, { method: 'POST', body: '{}' }))}>
            <Sparkles className="size-4" aria-hidden /> {busy ? 'Enriching…' : 'Enrich IPs'}
          </Button>
        )}
      >
        {a.indicators.length === 0 ? (
          <EmptyState icon={Radar} title="No public IPs on linked events" hint="Private and lab addresses are never sent to providers." />
        ) : (
          <div className="space-y-4">
            {a.indicators.map((i) => (
              <div key={i.ip}>
                <p className="mb-2 font-mono text-xs text-muted">{i.ip}</p>
                {i.results.length === 0 ? <p className="text-muted">Not looked up yet.</p> : <IntelTable results={i.results} />}
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card title="Possibly related events" icon={Link2}>
        <p className="mb-3 text-xs text-muted">Unlinked events within 24 h that share an IP, host or user. A shared attribute is a lead, not proof.</p>
        {a.related.length === 0 ? (
          <EmptyState icon={Link2} title="No related events found" />
        ) : (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead><tr>{['Occurred', 'Severity', 'Title', 'Why', ''].map((h) => <th key={h} className={table.th}>{h}</th>)}</tr></thead>
              <tbody>
                {(allRelated ? a.related : a.related.slice(0, 10)).map(({ event: e, reasons }) => (
                  <tr key={e.id} className={table.tr}>
                    <td className={`${table.td} whitespace-nowrap text-muted tabular-nums`}>{when(e.occurred_at)}</td>
                    <td className={table.td}><Badge tone={SEV_TONE[e.severity]}>{e.severity}</Badge></td>
                    <td className={`${table.td} max-w-xs truncate`} title={e.title}>{e.title}</td>
                    <td className={`${table.td} text-muted`}>{reasons.join(', ')}</td>
                    <td className={`${table.td} text-right`}>
                      {canWrite && (
                        <Button variant="ghost" disabled={busy} onClick={() => act(() => api(`/api/incidents/${id}/events`, { method: 'POST', body: JSON.stringify({ event_ids: [e.id] }) }))}>
                          Link
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {!allRelated && a.related.length > 10 && (
          <div className="mt-3 flex justify-center">
            <Button variant="ghost" onClick={() => setAllRelated(true)}>Show all {a.related.length}</Button>
          </div>
        )}
      </Card>
    </>
  )
}
