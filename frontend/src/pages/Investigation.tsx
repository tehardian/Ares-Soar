import { useEffect, useState, type ChangeEvent } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { Badge, Card, EmptyState, Loading, PageHeader, field, label, table } from '../ui'
import { incNo, when } from '../soc'
import type { Evidence } from './Evidence'

type Summary = { at: string; actor_username: string; body: string; incident_id: string; number: number; title: string }

export function AiAnalyst() {
  const [data, setData] = useState<{ configured: boolean; model: string; items: Summary[] } | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    api<typeof data>('/api/summaries').then(setData).catch((e) => setError(e.message))
  }, [])
  return (
    <div className="space-y-4">
      <PageHeader title="AI Security Analyst" subtitle="Incident summaries written by Claude. Assistance, not evidence." />
      {error && <p role="alert" className="text-state-fail">{error}</p>}
      {!data && !error && <Loading />}
      {data && !data.configured && (
        <Card><EmptyState title="AI analyst not configured" hint="Set ANTHROPIC_API_KEY in .env and restart the backend. Summaries send incident data to Anthropic." /></Card>
      )}
      {data?.configured && (
        <p className="text-xs text-ink-3">Model <span className="font-mono text-signal">{data.model}</span>. Ask for a summary from an incident's timeline.</p>
      )}
      {data && data.items.length === 0 && data.configured && <Card><EmptyState title="No summaries yet" /></Card>}
      {data?.items.map((s) => (
        <Card
          key={`${s.incident_id}-${s.at}`}
          title={`${incNo(s.number)} ${s.title}`}
          action={<Link className="text-xs text-action-text hover:underline" to={`/incidents/${s.incident_id}`}>Open incident</Link>}
        >
          <p className="mb-2 text-xs text-ink-3">
            <span className="font-mono">{when(s.at)}</span> · requested by {s.actor_username} <Badge tone="warn">AI assistance · not evidence</Badge>
          </p>
          <p className="whitespace-pre-wrap rounded-2 border border-dashed border-line-2 bg-surface-1 p-2">{s.body}</p>
        </Card>
      ))}
    </div>
  )
}

async function sha256(file: File) {
  const buf = await crypto.subtle.digest('SHA-256', await file.arrayBuffer())
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

/** Hashes a local file in the browser (nothing is uploaded) and looks the hash up in the evidence registry. */
export function DigitalForensics() {
  const [evidence, setEvidence] = useState<Evidence[] | null>(null)
  const [result, setResult] = useState<{ name: string; size: number; hash: string } | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    api<{ items: Evidence[] }>('/api/evidence').then((r) => setEvidence(r.items)).catch((e) => setError(e.message))
  }, [])

  async function pick(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0]
    if (!f) return
    setError('')
    setResult(null)
    try {
      setResult({ name: f.name, size: f.size, hash: await sha256(f) })
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const matches = result && evidence ? evidence.filter((ev) => ev.sha256 === result.hash) : []
  return (
    <div className="space-y-4">
      <PageHeader title="Digital Forensics" subtitle="Hash a file locally and check it against collected evidence" />
      {error && <p role="alert" className="text-state-fail">{error}</p>}
      <Card title="SHA-256 lookup">
        <label className={label} htmlFor="forensic-file">File (hashed in this browser, not uploaded)</label>
        <input id="forensic-file" type="file" className={field} onChange={pick} />
        {result && (
          <div className="mt-3 space-y-2">
            <p className="text-xs text-ink-2">{result.name} · <span className="font-mono">{result.size} B</span></p>
            <p className="break-all font-mono text-xs text-signal">{result.hash}</p>
            {matches.length === 0 ? (
              <Badge>no matching evidence</Badge>
            ) : (
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead><tr>{['Incident', 'Evidence file', 'Collected (UTC)', 'By'].map((h) => <th key={h} className={table.th}>{h}</th>)}</tr></thead>
                  <tbody>
                    {matches.map((m) => (
                      <tr key={m.id} className={table.tr}>
                        <td className={table.td}><Link className="text-action-text hover:underline" to={`/incidents/${m.incident_id}`}>{incNo(m.incident_number)}</Link></td>
                        <td className={`${table.td} ${table.mono}`}>{m.filename}</td>
                        <td className={`${table.td} ${table.mono} text-ink-2`}>{when(m.collected_at)}</td>
                        <td className={table.td}>{m.collected_by_username}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </Card>
    </div>
  )
}
