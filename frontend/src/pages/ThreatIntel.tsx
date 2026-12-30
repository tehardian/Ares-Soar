import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { ChevronDown } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../auth'
import { Badge, Button, Card, EmptyState, Loading, PageHeader, field, table } from '../ui'
import { INTEGRATION_LABEL, VERDICT_TONE, when, type IntelResult } from '../soc'

const STATUS_TEXT: Record<string, string> = { rate_limited: 'rate limited', not_configured: 'not configured', disabled: 'disabled', error: 'error' }

/** A provider's answer: verdict + score when it answered, otherwise why it didn't. */
export function Verdict({ r }: { r: Pick<IntelResult, 'status' | 'verdict' | 'score' | 'error'> }) {
  if (r.status !== 'ok') {
    return (
      <span title={r.error ?? undefined}>
        <Badge tone={r.status === 'error' ? 'fail' : r.status === 'rate_limited' ? 'warn' : 'neutral'}>{STATUS_TEXT[r.status] ?? r.status}</Badge>
      </span>
    )
  }
  return <Badge tone={VERDICT_TONE[r.verdict ?? 'unknown']}>{r.verdict} · {r.score}</Badge>
}

/** Short "key: value" line from a provider summary, skipping empty values. */
export function summaryText(s: Record<string, unknown>) {
  return Object.entries(s)
    .filter(([, v]) => v !== null && v !== '' && v !== undefined)
    .map(([k, v]) => `${k.replace('_', ' ')}: ${v}`)
    .join(' · ')
}

export function IntelTable({ results }: { results: IntelResult[] }) {
  return (
    <div className={table.wrap}>
      <table className={table.table}>
        <thead><tr>{['Provider', 'Verdict', 'Details', 'Checked'].map((h) => <th key={h} className={table.th}>{h}</th>)}</tr></thead>
        <tbody>
          {results.map((r) => (
            <tr key={r.provider} className={table.tr}>
              <td className={`${table.td} font-medium`}>{INTEGRATION_LABEL[r.provider] ?? r.provider}</td>
              <td className={table.td}><Verdict r={r} /></td>
              <td className={`${table.td} text-muted`}>{r.status === 'ok' ? summaryText(r.summary) : r.error ?? ''}</td>
              <td className={`${table.td} whitespace-nowrap text-muted tabular-nums`}>
                {r.looked_up_at ? `${when(r.looked_up_at)}${r.cached ? ' (cached)' : ''}` : '—'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

type HistoryRow = IntelResult & { id: number; ip: string }

export function ThreatIntel() {
  const { user } = useAuth()
  const canWrite = user?.role !== 'read_only'
  const [ip, setIp] = useState('')
  const [result, setResult] = useState<{ ip: string; results: IntelResult[] } | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [loadError, setLoadError] = useState('')
  const [rows, setRows] = useState<HistoryRow[]>([])
  const [next, setNext] = useState<number | null>(null)
  const [loaded, setLoaded] = useState(false)

  const load = useCallback(async (before: number | null) => {
    try {
      const p = await api<{ items: HistoryRow[]; next_before: number | null }>(`/api/intel/enrichments?limit=50${before ? `&before=${before}` : ''}`)
      setRows((r) => (before ? [...r, ...p.items] : p.items))
      setNext(p.next_before)
      setLoadError('')
    } catch (e) {
      setLoadError((e as Error).message)
    } finally {
      setLoaded(true)
    }
  }, [])
  useEffect(() => {
    load(null)
  }, [load])

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      setResult(await api('/api/intel/lookup', { method: 'POST', body: JSON.stringify({ ip }) }))
      load(null)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Threat Intelligence" subtitle="IP reputation from VirusTotal, AlienVault OTX and AbuseIPDB" />
      {canWrite && (
        <Card title="Look up an IP">
          <form onSubmit={submit} className="flex gap-2">
            <input className={field} placeholder="Public IPv4 or IPv6 address" value={ip} onChange={(e) => setIp(e.target.value)} required aria-label="IP address" />
            <Button variant="primary" type="submit" disabled={busy}>Look up</Button>
          </form>
          <p className="mt-2 text-xs text-muted">Private, lab and reserved addresses are never sent to providers. Results are cached for 24 hours.</p>
          {error && <p role="alert" className="mt-2 text-danger">{error}</p>}
          {result && <div className="mt-4"><p className="mb-2 font-mono text-xs text-muted">{result.ip}</p><IntelTable results={result.results} /></div>}
        </Card>
      )}
      <Card title="Lookup history">
        {loadError && <p role="alert" className="text-danger">{loadError}</p>}
        {!loaded && <Loading />}
        {loaded && !loadError && rows.length === 0 && <EmptyState title="No lookups yet" hint="Look up an IP here or enrich an incident." />}
        {rows.length > 0 && (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead><tr>{['Checked', 'IP', 'Provider', 'Verdict', 'Details'].map((h) => <th key={h} className={table.th}>{h}</th>)}</tr></thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id} className={table.tr}>
                    <td className={`${table.td} whitespace-nowrap text-muted tabular-nums`}>{r.looked_up_at && when(r.looked_up_at)}</td>
                    <td className={`${table.td} font-mono text-xs`}>{r.ip}</td>
                    <td className={table.td}>{INTEGRATION_LABEL[r.provider] ?? r.provider}</td>
                    <td className={table.td}><Verdict r={r} /></td>
                    <td className={`${table.td} text-muted`}>{r.status === 'ok' ? summaryText(r.summary) : r.error ?? ''}</td>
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
