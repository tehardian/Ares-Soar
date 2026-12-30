import { Fragment, useCallback, useEffect, useState, type ChangeEvent } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { useAuth } from '../auth'
import { Badge, Button, Card, EmptyState, Loading, PageHeader, field, table } from '../ui'
import { incNo, when } from '../soc'

export type Evidence = {
  id: string
  incident_id: string
  incident_number: number
  filename: string
  media_type: string
  size_bytes: number
  sha256: string
  source: string
  collected_by_username: string
  collected_at: string
  last_verification: 'verified' | 'verification_failed' | null
}
type Custody = { id: number; at: string; actor_username: string; action: string; sha256: string; note: string }

const MAX_BYTES = 10 * 1024 * 1024

function Integrity({ v }: { v: Evidence['last_verification'] }) {
  if (v === 'verified') return <Badge tone="ok">verified</Badge>
  if (v === 'verification_failed') return <Badge tone="fail">hash mismatch</Badge>
  return <Badge>not verified</Badge>
}

function EvidenceTable({ items, canHandle, showIncident, onChanged }: { items: Evidence[]; canHandle: boolean; showIncident?: boolean; onChanged: () => void }) {
  const [open, setOpen] = useState<string | null>(null)
  const [custody, setCustody] = useState<Custody[]>([])
  const [error, setError] = useState('')

  async function toggle(id: string) {
    if (open === id) return setOpen(null)
    setOpen(id)
    setCustody([]) // never show the previous file's custody under this one
    setError('')
    try {
      setCustody((await api<{ items: Custody[] }>(`/api/evidence/${id}/custody`)).items)
    } catch (e) {
      setError((e as Error).message)
    }
  }
  async function verify(id: string) {
    setError('')
    try {
      await api(`/api/evidence/${id}/verify`, { method: 'POST', body: '{}' })
      onChanged()
      if (open === id) setCustody((await api<{ items: Custody[] }>(`/api/evidence/${id}/custody`)).items)
    } catch (e) {
      setError((e as Error).message)
    }
  }

  return (
    <>
      {error && <p role="alert" className="mb-2 text-state-fail">{error}</p>}
      <div className={table.wrap}>
        <table className={table.table}>
          <thead>
            <tr>{[...(showIncident ? ['Incident'] : []), 'File', 'SHA-256 / size', 'Collected (UTC)', 'Integrity', ''].map((h) => <th key={h} className={table.th}>{h}</th>)}</tr>
          </thead>
          <tbody>
            {items.map((e) => (
              <Fragment key={e.id}>
                <tr className={table.tr}>
                  {showIncident && <td className={table.td}><Link to={`/incidents/${e.incident_id}`} className="text-action-text hover:underline">{incNo(e.incident_number)}</Link></td>}
                  <td className={table.td}>
                    <span className="font-medium">{e.filename}</span>
                    {e.source && <span className="block text-xs text-ink-2">from {e.source}</span>}
                  </td>
                  <td className={`${table.td} ${table.mono}`} title={e.sha256}>{e.sha256.slice(0, 12)}…<span className="block whitespace-nowrap text-ink-2">{e.size_bytes.toLocaleString('en-US')} B</span></td>
                  <td className={`${table.td} ${table.mono} whitespace-nowrap text-ink-2`}>{when(e.collected_at)}<span className="block">{e.collected_by_username}</span></td>
                  <td className={table.td}><Integrity v={e.last_verification} /></td>
                  <td className={`${table.td} whitespace-nowrap text-right`}>
                    <div className="flex justify-end gap-1">
                      <Button variant="ghost" onClick={() => toggle(e.id)} aria-expanded={open === e.id}>Custody</Button>
                      {canHandle && <Button onClick={() => verify(e.id)}>Verify</Button>}
                      {canHandle && <a className="inline-flex h-7 items-center rounded-1 border border-line-2 bg-surface-2 px-3 font-medium hover:bg-surface-3" href={`/api/evidence/${e.id}/download`} onClick={() => setTimeout(onChanged, 500)}>Download</a>}
                    </div>
                  </td>
                </tr>
                {open === e.id && (
                  <tr className="border-t border-line-1 bg-surface-2">
                    <td colSpan={showIncident ? 6 : 5} className="px-3 py-2">
                      <ol className="space-y-1">
                        {custody.map((c) => (
                          <li key={c.id} className="flex gap-3 text-xs">
                            <span className={`${table.mono} text-ink-2`}>{when(c.at)}</span>
                            <span className="w-36 font-mono uppercase tracking-[0.06em]">{c.action.replace('_', ' ')}</span>
                            <span>{c.actor_username}</span>
                            <span className={`${table.mono} text-ink-3`}>{c.sha256.slice(0, 16)}…</span>
                          </li>
                        ))}
                      </ol>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}

/** Evidence card on an incident: collect a file, list items with their integrity and custody. */
export function IncidentEvidence({ id, canWrite, onChanged }: { id: string; canWrite: boolean; onChanged: () => void }) {
  const [items, setItems] = useState<Evidence[] | null>(null)
  const [source, setSource] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    api<{ items: Evidence[] }>(`/api/incidents/${id}/evidence`).then((r) => setItems(r.items)).catch((e) => setError(e.message))
  }, [id])
  useEffect(load, [load])

  async function collect(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    if (file.size > MAX_BYTES) return setError('Files over 10 MiB are not accepted.')
    setBusy(true)
    setError('')
    try {
      const q = new URLSearchParams({ filename: file.name, source })
      await api(`/api/incidents/${id}/evidence?${q}`, {
        method: 'POST',
        body: file,
        headers: { 'Content-Type': file.type || 'application/octet-stream' },
      })
      setSource('')
      load()
      onChanged()
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="Evidence" flush={!!items?.length}>
      <div className={items?.length ? 'p-4 pb-3' : ''}>
        {canWrite && (
          <div className="flex flex-wrap items-center gap-2">
            <input className={`${field} w-56!`} placeholder="Source (host, path)" value={source} onChange={(e) => setSource(e.target.value)} maxLength={200} aria-label="Evidence source" />
            <label className={`inline-flex h-7 cursor-pointer items-center rounded-1 border border-line-2 bg-surface-2 px-3 font-medium focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-focus hover:bg-surface-3 ${busy ? 'pointer-events-none opacity-45' : ''}`}>
              {busy ? 'Hashing and storing…' : 'Collect file'}
              <input type="file" className="sr-only" onChange={collect} disabled={busy} />
            </label>
            <span className="text-xs text-ink-2">SHA-256 is recorded at collection. Max 10 MiB.</span>
          </div>
        )}
        {error && <p role="alert" className="mt-2 text-state-fail">{error}</p>}
      </div>
      {!items && !error && <Loading />}
      {items && items.length === 0 && <EmptyState title="No evidence collected" hint="Files attached here are hashed and every access is recorded." />}
      {items && items.length > 0 && <div className="px-4 pb-4"><EvidenceTable items={items} canHandle={canWrite} onChanged={load} /></div>}
    </Card>
  )
}

export function EvidenceRegistry() {
  const { user } = useAuth()
  const canHandle = user?.role === 'admin' || user?.role === 'analyst'
  const [items, setItems] = useState<Evidence[] | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    api<{ items: Evidence[] }>('/api/evidence').then((r) => setItems(r.items)).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])
  return (
    <div>
      <PageHeader title="Evidence Registry" subtitle="Every collected file, its SHA-256 and its chain of custody" />
      {error && <p role="alert" className="mb-3 text-state-fail">{error}</p>}
      <Card>
        {!items && !error && <Loading />}
        {items?.length === 0 ? (
          <EmptyState title="No evidence collected yet" hint="Collect files from an incident's Evidence card." />
        ) : (
          items && <EvidenceTable items={items} canHandle={canHandle} showIncident onChanged={load} />
        )}
      </Card>
    </div>
  )
}
