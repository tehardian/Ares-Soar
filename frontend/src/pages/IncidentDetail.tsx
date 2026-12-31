import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ArrowLeft, MessageSquare } from 'lucide-react'
import { api } from '../api'
import { tr, trServer, trState } from '../i18n'
import { useAuth } from '../auth'
import { IncidentAnalysis } from './IncidentAnalysis'
import { IncidentResponse } from './Response'
import { IncidentPlaybooks } from './Playbooks'
import { IncidentEvidence } from './Evidence'
import { IncidentConnectors } from './Connectors'
import { Badge, Button, Card, EmptyState, Heads, Loading, SeverityMark, field, label, table, ErrorNote } from '../ui'
import {
  NEXT_STATUS, SEVERITIES, STATUS_TONE, incNo, when,
  type EventRow, type Incident, type Severity, type Status, type TimelineEntry,
} from '../soc'

type Detail = { incident: Incident; events: EventRow[]; more_events: number; timeline: TimelineEntry[] }

function describe(t: TimelineEntry) {
  const val = (v: unknown) => (v == null ? '—' : t.kind === 'title_changed' ? String(v) : trState(String(v)))
  const d = t.data as { old?: unknown; new?: unknown; event_id?: string; automatic?: boolean; earlier?: number | null; linked?: number; counted?: number; reasons?: string[] }
  switch (t.kind) {
    case 'created': return d.automatic ? tr('created the incident automatically from an alert') : tr('created the incident')
    case 'events_linked': {
      const why = d.reasons?.map((r) => tr(r === 'host_ip' ? 'same host and source IP' : 'same host and rule')).join(', ')
      return [
        d.linked ? tr('linked {n} alerts', { n: d.linked }) : '',
        d.counted ? tr('counted {n} more alerts', { n: d.counted }) : '',
      ].filter(Boolean).join(', ') + (why ? ` (${why})` : '')
    }
    case 'comment': return tr('commented')
    case 'enriched': return tr('ran threat-intel enrichment')
    case 'response': return tr('response action')
    case 'evidence': return tr('collected evidence')
    case 'ai_summary': return tr('requested an AI summary')
    case 'playbook': return tr('used a playbook')
    case 'connector': return tr('used a connector')
    case 'event_linked': return tr('linked event {id}', { id: String(d.event_id).slice(0, 8) })
    case 'assigned': return d.new ? tr('changed the assignee') : tr('unassigned the incident')
    default: return `${trState(t.kind.replace('_changed', ''))}: ${val(d.old)} → ${val(d.new)}`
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

  if (!d) return error ? <ErrorNote>{error}</ErrorNote> : <Loading />
  const inc = d.incident
  const staff = user?.role !== 'read_only'
  const canWrite = staff && inc.status !== 'closed'

  return (
    <div className="space-y-4">
      <Link to="/incidents" className="inline-flex items-center gap-1 text-ink-2 hover:text-ink-1">
        <ArrowLeft className="size-4" aria-hidden /> {tr('Incidents')}
      </Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="font-mono text-xs text-ink-2">{incNo(inc.number)}</p>
          <h1 className="text-xl font-semibold tracking-tight">{inc.title}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <SeverityMark level={inc.severity} />
            <Badge tone={STATUS_TONE[inc.status]}>{trServer(inc.status)}</Badge>
            {!inc.created_by && <Badge plain>{tr('automatic')}</Badge>}
            <span className="text-xs text-ink-2">
              {tr('confidence')} {inc.confidence ?? '—'} · {tr('opened by')} {inc.created_by_username} · {when(inc.created_at)}
            </span>
          </div>
        </div>
        {canWrite && (
          <div className="flex flex-wrap gap-2">
            {NEXT_STATUS[inc.status].map((s: Status) => (
              <Button key={s} disabled={busy} onClick={() => patch({ status: s })}>
                {s === 'investigating' && inc.status === 'resolved' ? tr('Reopen') : tr('Mark {status}', { status: trServer(s) })}
              </Button>
            ))}
          </div>
        )}
      </div>
      {error && <ErrorNote>{error}</ErrorNote>}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="space-y-4">
          {inc.description && <Card title={tr('Description')}><p className="whitespace-pre-wrap">{inc.description}</p></Card>}
          <Card title={tr('Linked events')}>
            {d.events.length === 0 ? (
              <EmptyState title={tr('No linked events')} hint={tr('Link events from Live Monitoring.')} />
            ) : (
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead><tr><Heads cols={['Occurred', 'Source', 'Severity', 'Title', 'Host']} /></tr></thead>
                  <tbody>
                    {d.events.map((e) => (
                      <tr key={e.id} className={table.tr}>
                        <td className={`${table.td} whitespace-nowrap text-ink-2 tabular-nums`}>{when(e.occurred_at)}</td>
                        <td className={`${table.td} font-mono text-xs`}>{e.source}</td>
                        <td className={table.td}><SeverityMark level={e.severity} /></td>
                        <td className={`${table.td} min-w-60`}>{e.title}</td>
                        <td className={`${table.td} text-ink-2`}>{e.host ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {d.more_events > 0 && <p className="mt-2 text-xs text-ink-2">{tr('{n} more matching alerts are counted but not listed here.', { n: d.more_events })}</p>}
          </Card>
          <Card
            title={tr('Timeline')}
            action={canWrite && (
              <Button disabled={busy} onClick={() => act(() => api(`/api/incidents/${id}/summary`, { method: 'POST', body: '{}' }))}>
                {busy ? tr('Working…') : tr('Summarize with AI')}
              </Button>
            )}
          >
            <ol className="space-y-3 border-l border-line-1 pl-4">
              {d.timeline.map((t) => (
                <li key={t.id} className="relative">
                  <span className="absolute -left-[21px] top-1.5 size-2 rounded-full bg-signal" aria-hidden />
                  <p>
                    <span className="font-medium">{t.actor_username}</span> <span className="text-ink-2">{describe(t)}</span>
                    {t.kind === 'ai_summary' && <> <Badge tone="warn">{tr('AI assistance · not evidence')}</Badge></>}
                  </p>
                  {typeof t.data.earlier === 'number' && <p className="text-ink-2">{tr('Earlier incident with the same alerts: {no}', { no: incNo(t.data.earlier) })}</p>}
                  {t.body && <p className={`mt-1 whitespace-pre-wrap rounded-1 p-2 ${t.kind === 'ai_summary' ? 'border border-dashed border-line-2 bg-surface-1' : 'bg-surface-2'}`}>{t.kind === 'playbook' ? trServer(t.body) : t.body}</p>}
                  <p className="text-xs text-ink-2 tabular-nums">{when(t.at)}</p>
                </li>
              ))}
            </ol>
            {canWrite && (
              <form onSubmit={addComment} className="mt-4 flex gap-2">
                <input className={field} placeholder={tr('Add a comment…')} value={comment} onChange={(e) => setComment(e.target.value)} maxLength={5000} aria-label={tr('Comment')} />
                <Button type="submit" disabled={busy || !comment.trim()}>
                  <MessageSquare className="size-4" aria-hidden /> {tr('Post')}
                </Button>
              </form>
            )}
          </Card>
          <IncidentAnalysis id={inc.id} canWrite={canWrite} version={d.timeline.length} onChanged={load} />
          <IncidentPlaybooks id={inc.id} canWrite={canWrite} version={d.timeline.length} onChanged={load} />
          {staff && <IncidentResponse
            id={inc.id}
            ips={[...new Set(d.events.flatMap((e) => [e.src_ip, e.dst_ip]).filter((ip): ip is string => !!ip))]}
            canWrite={canWrite}
            version={d.timeline.length}
            onChanged={load}
          />}
          {staff && <IncidentEvidence id={inc.id} canWrite={canWrite} onChanged={load} />}
          {staff && <IncidentConnectors id={inc.id} ips={[...new Set(d.events.flatMap((e) => [e.src_ip, e.dst_ip]).filter((ip): ip is string => !!ip))]} canWrite={canWrite} onChanged={load} />}
        </div>

        <Card title={tr('Details')} className="h-fit">
          <dl className="space-y-3">
            <div>
              <dt className={label}>{tr('Assignee')}</dt>
              <dd className="flex items-center justify-between gap-2">
                <span>{inc.assignee_username ?? tr('Unassigned')}</span>
                {canWrite && (inc.assignee_id === user?.id ? (
                  <Button variant="ghost" disabled={busy} onClick={() => patch({ assignee_id: null })}>{tr('Unassign')}</Button>
                ) : (
                  <Button variant="ghost" disabled={busy} onClick={() => patch({ assignee_id: user?.id })}>{tr('Assign to me')}</Button>
                ))}
              </dd>
            </div>
            <div>
              <dt className={label}>{tr('Severity')}</dt>
              <dd>
                <select className={field} value={inc.severity} disabled={!canWrite || busy} onChange={(e) => patch({ severity: e.target.value as Severity })} aria-label={tr('Severity')}>
                  {SEVERITIES.map((s) => <option key={s} value={s}>{trServer(s)}</option>)}
                </select>
              </dd>
            </div>
            <div>
              <dt className={label}>{tr('Confidence (0–100)')}</dt>
              <dd>
                <input
                  type="number" min={0} max={100} className={field} disabled={!canWrite || busy} defaultValue={inc.confidence ?? ''} key={inc.updated_at}
                  onBlur={(e) => {
                    const v = e.target.value === '' ? null : Number(e.target.value)
                    if (v !== inc.confidence) patch({ confidence: v })
                  }}
                  aria-label={tr('Confidence')}
                />
              </dd>
            </div>
            <div>
              <dt className={label}>{tr('Disposition')}</dt>
              <dd>
                <select className={field} value={inc.disposition ?? ''} disabled={!canWrite || busy} onChange={(e) => patch({ disposition: e.target.value || null })} aria-label={tr('Disposition')}>
                  <option value="">{tr('not set')}</option>
                  <option value="true_positive">{tr('true positive')}</option>
                  <option value="false_positive">{tr('false positive')}</option>
                  <option value="benign">{tr('benign')}</option>
                </select>
              </dd>
            </div>
            {inc.resolved_at && <div><dt className={label}>{tr('Resolved')}</dt><dd className="tabular-nums">{when(inc.resolved_at)}</dd></div>}
          </dl>
        </Card>
      </div>
    </div>
  )
}
