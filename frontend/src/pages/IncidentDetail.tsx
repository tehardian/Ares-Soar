import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ArrowLeft, MessageSquare } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../auth'
import { IncidentAnalysis } from './IncidentAnalysis'
import { IncidentResponse } from './Response'
import { IncidentEvidence } from './Evidence'
import { IncidentConnectors } from './Connectors'
import { Badge, Button, Card, EmptyState, SeverityMark, field, table } from '../ui'
import {
  NEXT_STATUS, SEVERITIES, STATUS_TONE, incNo, when,
  type EventRow, type Incident, type Severity, type Status, type TimelineEntry,
} from '../soc'

type Detail = { incident: Incident; events: EventRow[]; timeline: TimelineEntry[] }

function describe(t: TimelineEntry) {
  const d = t.data as { old?: unknown; new?: unknown; event_id?: string }
  switch (t.kind) {
    case 'created': return 'created the incident'
    case 'comment': return 'commented'
    case 'enriched': return 'ran threat-intel enrichment'
    case 'response': return 'response action'
    case 'evidence': return 'collected evidence'
    case 'ai_summary': return 'requested an AI summary'
    case 'connector': return 'used a connector'
    case 'event_linked': return `linked event ${String(d.event_id).slice(0, 8)}`
    case 'assigned': return d.new ? 'changed the assignee' : 'unassigned the incident'
    default: return `${t.kind.replace('_changed', '')}: ${d.old ?? '—'} → ${d.new ?? '—'}`
  }
}

export function IncidentDetail() {
  const { id } = useParams()
  const { user } = useAuth()
  const [d, setD] = useState<Detail | null>(null)
  const [error, setError] = useState('')
  const [comment, setComment] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    api<Detail>(`/api/incidents/${id}`).then(setD).catch((e) => setError(e.message))
  }, [id])
  useEffect(load, [load])

  async function act(fn: () => Promise<unknown>) {
    setBusy(true)
    setError('')
    try {
      await fn()
      load()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const patch = (body: object) => act(() => api(`/api/incidents/${id}`, { method: 'PATCH', body: JSON.stringify(body) }))

  function addComment(e: FormEvent) {
    e.preventDefault()
    act(() => api(`/api/incidents/${id}/comments`, { method: 'POST', body: JSON.stringify({ body: comment }) }).then(() => setComment('')))
  }

  if (!d) return error ? <p role="alert" className="text-danger">{error}</p> : null
  const inc = d.incident
  const canWrite = user?.role !== 'read_only' && inc.status !== 'closed'

  return (
    <div className="space-y-4">
      <Link to="/incidents" className="inline-flex items-center gap-1 text-muted hover:text-fg">
        <ArrowLeft className="size-4" aria-hidden /> Incidents
      </Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-xs text-muted">{incNo(inc.number)}</p>
          <h1 className="text-xl font-semibold tracking-tight">{inc.title}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <SeverityMark level={inc.severity} />
            <Badge tone={STATUS_TONE[inc.status]}>{inc.status}</Badge>
            <span className="text-xs text-muted">
              confidence {inc.confidence ?? '—'} · opened by {inc.created_by_username} · {when(inc.created_at)}
            </span>
          </div>
        </div>
        {canWrite && (
          <div className="flex flex-wrap gap-2">
            {NEXT_STATUS[inc.status].map((s: Status) => (
              <Button key={s} disabled={busy} onClick={() => patch({ status: s })}>
                {s === 'investigating' && inc.status === 'resolved' ? 'Reopen' : `Mark ${s}`}
              </Button>
            ))}
          </div>
        )}
      </div>
      {error && <p role="alert" className="text-danger">{error}</p>}

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="space-y-4">
          {inc.description && <Card title="Description"><p className="whitespace-pre-wrap">{inc.description}</p></Card>}
          <Card title="Linked events">
            {d.events.length === 0 ? (
              <EmptyState title="No linked events" hint="Link events from Live Monitoring." />
            ) : (
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead><tr>{['Occurred', 'Source', 'Severity', 'Title', 'Host'].map((h) => <th key={h} className={table.th}>{h}</th>)}</tr></thead>
                  <tbody>
                    {d.events.map((e) => (
                      <tr key={e.id} className={table.tr}>
                        <td className={`${table.td} whitespace-nowrap text-muted tabular-nums`}>{when(e.occurred_at)}</td>
                        <td className={`${table.td} font-mono text-xs`}>{e.source}</td>
                        <td className={table.td}><SeverityMark level={e.severity} /></td>
                        <td className={`${table.td} min-w-60`}>{e.title}</td>
                        <td className={`${table.td} text-muted`}>{e.host ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
          <IncidentAnalysis id={inc.id} canWrite={canWrite} version={d.timeline.length} onChanged={load} />
          <IncidentResponse
            id={inc.id}
            ips={[...new Set(d.events.flatMap((e) => [e.src_ip, e.dst_ip]).filter((ip): ip is string => !!ip))]}
            canWrite={canWrite}
            version={d.timeline.length}
            onChanged={load}
          />
          <IncidentEvidence id={inc.id} canWrite={canWrite} onChanged={load} />
          <IncidentConnectors id={inc.id} ips={[...new Set(d.events.flatMap((e) => [e.src_ip, e.dst_ip]).filter((ip): ip is string => !!ip))]} canWrite={canWrite} onChanged={load} />
          <Card
            title="Timeline"
            action={canWrite && (
              <Button disabled={busy} onClick={() => act(() => api(`/api/incidents/${id}/summary`, { method: 'POST', body: '{}' }))}>
                {busy ? 'Working…' : 'Summarize with AI'}
              </Button>
            )}
          >
            <ol className="space-y-3 border-l border-line pl-4">
              {d.timeline.map((t) => (
                <li key={t.id} className="relative">
                  <span className="absolute -left-[21px] top-1.5 size-2 rounded-full bg-accent" aria-hidden />
                  <p>
                    <span className="font-medium">{t.actor_username}</span> <span className="text-muted">{describe(t)}</span>
                    {t.kind === 'ai_summary' && <> <Badge tone="warn">AI assistance · not evidence</Badge></>}
                  </p>
                  {t.body && <p className={`mt-1 whitespace-pre-wrap rounded-md p-2 ${t.kind === 'ai_summary' ? 'border border-dashed border-line-2 bg-surface-1' : 'bg-panel-2'}`}>{t.body}</p>}
                  <p className="text-xs text-muted tabular-nums">{when(t.at)}</p>
                </li>
              ))}
            </ol>
            {canWrite && (
              <form onSubmit={addComment} className="mt-4 flex gap-2">
                <input className={field} placeholder="Add a comment…" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={5000} aria-label="Comment" />
                <Button type="submit" variant="primary" disabled={busy || !comment.trim()}>
                  <MessageSquare className="size-4" aria-hidden /> Post
                </Button>
              </form>
            )}
          </Card>
        </div>

        <Card title="Details" className="h-fit">
          <dl className="space-y-3">
            <div>
              <dt className="text-xs text-muted">Assignee</dt>
              <dd className="flex items-center justify-between gap-2">
                <span>{inc.assignee_username ?? 'Unassigned'}</span>
                {canWrite && (inc.assignee_id === user?.id ? (
                  <Button variant="ghost" disabled={busy} onClick={() => patch({ assignee_id: null })}>Unassign</Button>
                ) : (
                  <Button variant="ghost" disabled={busy} onClick={() => patch({ assignee_id: user?.id })}>Assign to me</Button>
                ))}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted">Severity</dt>
              <dd>
                <select className={field} value={inc.severity} disabled={!canWrite || busy} onChange={(e) => patch({ severity: e.target.value as Severity })} aria-label="Severity">
                  {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
                </select>
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted">Confidence (0–100)</dt>
              <dd>
                <input
                  type="number" min={0} max={100} className={field} disabled={!canWrite || busy} defaultValue={inc.confidence ?? ''} key={inc.updated_at}
                  onBlur={(e) => {
                    const v = e.target.value === '' ? null : Number(e.target.value)
                    if (v !== inc.confidence) patch({ confidence: v })
                  }}
                  aria-label="Confidence"
                />
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted">Disposition</dt>
              <dd>
                <select className={field} value={inc.disposition ?? ''} disabled={!canWrite || busy} onChange={(e) => patch({ disposition: e.target.value || null })} aria-label="Disposition">
                  <option value="">not set</option>
                  <option value="true_positive">true positive</option>
                  <option value="false_positive">false positive</option>
                  <option value="benign">benign</option>
                </select>
              </dd>
            </div>
            {inc.resolved_at && <div><dt className="text-xs text-muted">Resolved</dt><dd className="tabular-nums">{when(inc.resolved_at)}</dd></div>}
          </dl>
        </Card>
      </div>
    </div>
  )
}
