import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { tr, trServer } from '../i18n'
import { useAuth } from '../auth'
import { Badge, Card, EmptyState, FileButton, Heads, Loading, PageHeader, table, ErrorNote } from '../ui'
import { incNo, when } from '../soc'
import type { Evidence } from './Evidence'
import { LlmSettings } from './LlmSettings'

type Summary = { at: string; actor_username: string; body: string; incident_id: string; number: number; title: string; model: string | null }
type Summaries = {
  configured: boolean
  profile?: string
  model?: string
  destination?: string
  problem: string | null
  items: Summary[]
}

export function AiAnalyst() {
  const { user } = useAuth()
  const admin = user?.role === 'admin'
  const [data, setData] = useState<Summaries | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    api<Summaries>('/api/summaries').then((d) => { setData(d); setError('') }).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])
  return (
    <div className="space-y-4">
      <PageHeader title={tr('AI Security Analyst')} subtitle={tr('Incident summaries written by a language model. Assistance, not evidence.')} />
      {error && <ErrorNote>{error}</ErrorNote>}
      {!data && !error && <Loading />}
      {admin && <LlmSettings onChanged={load} />}
      {data?.problem && <ErrorNote>{tr('The active profile {name} cannot be used: {why}.', { name: data.profile ?? '', why: trServer(data.problem) })}</ErrorNote>}
      {data && !data.configured && !data.problem && !admin && (
        <Card><EmptyState title={tr('AI analyst not configured')} hint={tr('An administrator adds a model profile on this page.')} /></Card>
      )}
      {data?.configured && (
        <p className="text-xs text-ink-3">{tr('Summaries use')} <span className="font-mono break-all text-signal">{data.model}</span> {tr('and send incident data to')} <span className="font-mono break-all">{data.destination}</span>. {tr("Ask for one from an incident's timeline.")}</p>
      )}
      {data && data.items.length === 0 && data.configured && <Card><EmptyState title={tr('No summaries yet')} /></Card>}
      {data?.items.map((s) => (
        <Card
          key={`${s.incident_id}-${s.at}`}
          title={`${incNo(s.number)} ${s.title}`}
          action={<Link className="text-xs text-action-text hover:underline" to={`/incidents/${s.incident_id}`}>{tr('Open incident')}</Link>}
        >
          <p className="mb-2 text-xs text-ink-3">
            <span className="font-mono">{when(s.at)}</span> · {tr('requested by {name}', { name: s.actor_username })}{s.model && <> · <span className="font-mono">{s.model}</span></>} <Badge tone="warn">{tr('AI assistance · not evidence')}</Badge>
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

  async function pick(f: File) {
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
      <PageHeader title={tr('Digital Forensics')} subtitle={tr('Hash a file locally and check it against collected evidence')} />
      {error && <ErrorNote>{error}</ErrorNote>}
      <Card title={tr('SHA-256 lookup')}>
        <div className="flex flex-wrap items-center gap-2">
          <FileButton onPick={pick}>{tr('Choose file')}</FileButton>
          <span className="text-xs text-ink-2">{tr('Hashed in this browser, never uploaded.')}</span>
        </div>
        {result && (
          <div className="mt-3 space-y-2">
            <p className="text-xs text-ink-2">{result.name} · <span className="font-mono">{result.size} B</span></p>
            <p className="break-all font-mono text-xs text-signal">{result.hash}</p>
            {matches.length === 0 ? (
              <Badge>{tr('no matching evidence')}</Badge>
            ) : (
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead><tr><Heads cols={['Incident', 'Evidence file', 'Collected (UTC)', 'By']} /></tr></thead>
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
