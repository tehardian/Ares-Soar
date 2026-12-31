import { Fragment, useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Sparkles, Trash2 } from 'lucide-react'
import { ApiError, api } from '../api'
import { lang, tr, trServer, trState } from '../i18n'
import { useAuth } from '../auth'
import { Badge, Button, Card, DryRun, EmptyState, Heads, Loading, PageHeader, field, table, type Tone, ErrorNote } from '../ui'
import { incNo, when } from '../soc'

type AiProposal = {
  reason: string; confidence: 'low' | 'medium' | 'high'; model: string; destination: string
  events: { id: string; title: string; occurred_at: string }[]
}
/** Where a proposal would send incident data; the same model writes summaries. */
type Analyst = { configured: boolean; model?: string; destination?: string }
type Check = { name: string; passed: boolean; detail: string }
export type ResponseAction = {
  id: string; incident_id: string; incident_number: number; playbook: string; action: string; target: string
  mode: string; status: string; policy: { request?: Check[]; approval?: Check[] }
  /** null: ARES asked, during an automatic playbook run. */
  requested_by: string | null; requested_by_username: string; playbook_chosen_by_username: string | null; requested_at: string
  decided_by_username: string | null; decided_at: string | null; decision_note: string
  executed_at: string | null; result: { would_run?: string }; verification: { passed?: boolean; check?: string }
  rolled_back_by_username: string | null; rolled_back_at: string | null
  ai_proposal: AiProposal | null; playbook_run_id: string | null
}
type AllowEntry = { id: number; target: string; note: string; created_by_username: string; created_at: string }

const STATUS_TONE: Record<string, Tone> = {
  pending_approval: 'warn', rejected: 'neutral', verified: 'ok', verification_failed: 'fail', rolled_back: 'action', rollback_failed: 'fail',
}

/** A policy denial lists the checks that failed; other errors show their message. */
export function errText(e: unknown) {
  if (e instanceof ApiError && e.error === 'policy_denied') {
    const checks = (e.body as { checks?: Check[] })?.checks ?? []
    return tr('Policy denied: {checks}', { checks: checks.filter((c) => !c.passed).map((c) => `${c.name} (${c.detail})`).join('; ') })
  }
  return (e as Error).message
}

/** What the AI said, for the approver to judge. Always plain text. */
function Proposal({ p }: { p: AiProposal }) {
  return (
    // Stays inside the screen on a phone, where the table around it scrolls sideways.
    <div className="sticky left-3 max-w-[calc(100vw-5.75rem)] rounded-1 border border-dashed border-line-2 p-2">
      <p className="flex flex-wrap items-center gap-2 text-xs text-ink-2">
        <Badge tone="warn">{tr('AI proposal · not evidence')}</Badge>
        {tr("Model's own confidence: {level}", { level: trServer(p.confidence) })} · <span className="font-mono break-all">{p.model}</span>
      </p>
      <p className="mt-1 whitespace-pre-wrap break-words">{p.reason}</p>
      <p className="mt-1 text-xs text-ink-2">{tr('Cited events')}:</p>
      <ul className="list-disc pl-5 text-xs text-ink-2">
        {p.events.map((e) => <li key={e.id} className="break-words">{e.title} · {when(e.occurred_at)}</li>)}
      </ul>
    </div>
  )
}

/** Response actions with the buttons the caller's role allows. Approval is admin-only and four-eyes. */
export function ActionsTable({ items, onChanged, showIncident }: { items: ResponseAction[]; onChanged: () => void; showIncident?: boolean }) {
  const { user } = useAuth()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function act(a: ResponseAction, verb: 'approve' | 'reject' | 'rollback') {
    if (verb === 'reject' && !window.confirm(tr('Reject the request to block {ip}?', { ip: a.target }))) return
    if (verb === 'rollback' && !window.confirm(tr('Roll back the block of {ip}?', { ip: a.target }))) return
    setBusy(true)
    setError('')
    try {
      await api(`/api/response/actions/${a.id}/${verb}`, { method: 'POST', body: JSON.stringify({ note: '' }) })
      onChanged()
    } catch (e) {
      setError(errText(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      {error && <ErrorNote className="mb-2">{error}</ErrorNote>}
      <div className={table.wrap}>
        <table className={table.table}>
          <thead><tr><Heads cols={['Requested', ...(showIncident ? ['Incident' as const] : []), 'Action', 'Status', '']} /></tr></thead>
          <tbody>
            {items.map((a) => (
              <Fragment key={a.id}>
              {a.ai_proposal && <tr><td className={table.td} colSpan={showIncident ? 5 : 4}><Proposal p={a.ai_proposal} /></td></tr>}
              <tr className={table.tr}>
                <td className={`${table.td} whitespace-nowrap text-ink-2 tabular-nums`}>{when(a.requested_at)}<span className="block text-xs">{tr('by {name}', { name: a.requested_by_username })}{a.playbook_run_id && ` · ${tr('from a playbook')}`}</span>{a.playbook_chosen_by_username && <span className="block text-xs">{tr('playbook chosen by {name}', { name: a.playbook_chosen_by_username })}</span>}</td>
                {showIncident && <td className={table.td}><Link to={`/incidents/${a.incident_id}`} className="text-action-text hover:underline">{incNo(a.incident_number)}</Link></td>}
                <td className={`${table.td} max-w-64`}>
                  <span className="flex flex-wrap items-center gap-2"><span className="font-mono text-xs">{tr('block')} {a.target}</span><DryRun /></span>
                  {a.result.would_run && <p className="mt-0.5 truncate font-mono text-xs text-ink-2" title={a.result.would_run}>{tr('would run')}: {a.result.would_run}</p>}
                </td>
                <td className={table.td}>
                  <Badge tone={STATUS_TONE[a.status] ?? 'neutral'}>{trState(a.status)}</Badge>
                  <div className="text-xs text-ink-2">
                    {a.verification.passed !== undefined && <p>{a.verification.passed ? tr('verification passed') : tr('verification FAILED')}</p>}
                    {a.decided_by_username && <p>{tr(a.status === 'rejected' ? 'rejected by {name}' : 'approved by {name}', { name: a.decided_by_username })}</p>}
                    {a.rolled_back_by_username && <p>{tr('rolled back by {name}', { name: a.rolled_back_by_username })}</p>}
                  </div>
                </td>
                <td className={`${table.td} whitespace-nowrap text-right`}>
                  {a.status === 'pending_approval' && user?.role === 'admin' && (
                    <>
                      {a.requested_by !== user.id && <Button disabled={busy} onClick={() => act(a, 'approve')}>{tr('Approve')}</Button>}
                      <Button variant="ghost" disabled={busy} onClick={() => act(a, 'reject')}>{tr('Reject')}</Button>
                    </>
                  )}
                  {(a.status === 'verified' || a.status === 'rollback_failed') && user?.role === 'admin' && (
                    <Button variant="ghost" disabled={busy} onClick={() => act(a, 'rollback')}>{tr('Roll back')}</Button>
                  )}
                </td>
              </tr>
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}

/** Response card on an incident: request a dry-run block for an IP seen on its linked events. */
export function IncidentResponse({ id, ips, canWrite, version, onChanged }: { id: string; ips: string[]; canWrite: boolean; version: unknown; onChanged: () => void }) {
  const [items, setItems] = useState<ResponseAction[] | null>(null)
  const [target, setTarget] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    api<{ items: ResponseAction[] }>(`/api/incidents/${id}/responses`).then((r) => setItems(r.items)).catch((e) => setError(e.message))
  }, [id])
  useEffect(load, [load, version])
  const [analyst, setAnalyst] = useState<Analyst | null>(null)
  const [asking, setAsking] = useState(false)
  const [none, setNone] = useState('')
  const canAsk = canWrite && ips.length > 0
  useEffect(() => {
    if (canAsk) api<Analyst>('/api/summaries').then(setAnalyst).catch(() => setAnalyst(null))
  }, [canAsk])

  async function ask() {
    setBusy(true)
    setAsking(true)
    setError('')
    setNone('')
    try {
      const r = await api<{ action: ResponseAction | null; reason?: string }>(`/api/incidents/${id}/responses/propose`, { method: 'POST', body: JSON.stringify({ lang }) })
      if (!r.action) setNone(r.reason ?? '')
      onChanged()
    } catch (err) {
      setError(errText(err))
    } finally {
      setBusy(false)
      setAsking(false)
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api(`/api/incidents/${id}/responses`, { method: 'POST', body: JSON.stringify({ playbook: 'block-ip', target: target || ips[0] }) })
      onChanged()
    } catch (err) {
      setError(errText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title={tr('Response')}>
      {canWrite && ips.length > 0 && (
        <form onSubmit={submit} className="mb-3 flex gap-2">
          <select className={field} value={target || ips[0]} onChange={(e) => setTarget(e.target.value)} aria-label={tr('Target IP')}>
            {ips.map((ip) => <option key={ip}>{ip}</option>)}
          </select>
          <Button variant="primary" type="submit" disabled={busy} className="whitespace-nowrap">{tr('Request block (dry run)')}</Button>
        </form>
      )}
      {canAsk && analyst?.configured && (
        <div className="mb-3">
          <Button disabled={busy} onClick={ask}><Sparkles aria-hidden /> {asking ? tr('Working…') : tr('Ask AI for a proposal')}</Button>
          <p className="mt-1 text-xs break-words text-ink-2">{tr('Sends this incident to {model} at {url}. The AI only proposes; a second person decides.', { model: analyst.model ?? '', url: analyst.destination ?? '' })}</p>
        </div>
      )}
      {none && <p role="status" className="mb-3 rounded-1 border border-dashed border-line-2 p-2 whitespace-pre-wrap break-words">{tr('The AI proposes no action')}: {none}</p>}
      <div className="mb-3"><DryRun>{tr('Nothing outside ARES changes. Requires an allowlisted target and approval by a second admin; the result is verified before it counts.')}</DryRun></div>
      {error && <ErrorNote className="mb-2">{error}</ErrorNote>}
      {!items && !error && <Loading />}
      {items && items.length === 0 && <EmptyState title={tr('No response actions')} />}
      {items && items.length > 0 && <ActionsTable items={items} onChanged={onChanged} />}
    </Card>
  )
}

export function ResponseCenter() {
  const { user } = useAuth()
  const [actions, setActions] = useState<ResponseAction[] | null>(null)
  const [allow, setAllow] = useState<AllowEntry[] | null>(null)
  const [target, setTarget] = useState('')
  const [note, setNote] = useState('')
  const [error, setError] = useState('')

  const load = useCallback(() => {
    api<{ items: ResponseAction[] }>('/api/response/actions?limit=100').then((r) => setActions(r.items)).catch((e) => setError(e.message))
    api<{ items: AllowEntry[] }>('/api/response/allowlist').then((r) => setAllow(r.items)).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  async function call(fn: () => Promise<unknown>): Promise<boolean> {
    setError('')
    try {
      await fn()
      load()
      return true
    } catch (e) {
      setError(errText(e))
      return false
    }
  }

  const pending = actions?.filter((a) => a.status === 'pending_approval') ?? []
  return (
    <div className="space-y-4">
      <PageHeader title={tr('Response Center')} subtitle={tr('Policy-checked, approved and verified response actions (dry run)')} />
      {error && <ErrorNote>{error}</ErrorNote>}
      <Card title={actions ? `${tr('Awaiting approval')} (${pending.length})` : tr('Awaiting approval')}>
        {!actions ? !error && <Loading /> : pending.length === 0 ? <EmptyState title={tr('Nothing awaiting approval')} /> : <ActionsTable items={pending} onChanged={load} showIncident />}
      </Card>
      <Card title={tr('All actions')}>
        {!actions ? (
          !error && <Loading />
        ) : actions.length === 0 ? (
          <EmptyState title={tr('No response actions yet')} hint={tr("Request one from an incident's Response card.")} />
        ) : (
          <ActionsTable items={actions} onChanged={load} showIncident />
        )}
      </Card>
      <Card title={tr('Target allowlist')}>
        <p className="mb-3 text-xs text-ink-2">{tr('A response may only target addresses inside these ranges. IPv4 /16 or narrower, IPv6 /48 or narrower.')}</p>
        {user?.role === 'admin' && (
          <form
            className="mb-3 flex gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              call(() => api('/api/response/allowlist', { method: 'POST', body: JSON.stringify({ target, note }) })).then((ok) => { if (ok) { setTarget(''); setNote('') } })
            }}
          >
            <input className={field} placeholder={tr('IP or CIDR, e.g. 198.51.100.0/24')} value={target} onChange={(e) => setTarget(e.target.value)} required aria-label={tr('Allowlist target')} />
            <input className={field} placeholder={tr('Note')} value={note} onChange={(e) => setNote(e.target.value)} aria-label={tr('Note')} />
            <Button variant="primary" type="submit">{tr('Add')}</Button>
          </form>
        )}
        {!allow && !error && <Loading />}
        {allow && allow.length === 0 && <EmptyState title={tr('Allowlist is empty')} hint={tr('Every response request is denied until an admin adds a range.')} />}
        {allow && allow.length > 0 && (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead><tr><Heads cols={['Target', 'Note', 'Added', '']} /></tr></thead>
              <tbody>
                {allow.map((l) => (
                  <tr key={l.id} className={table.tr}>
                    <td className={`${table.td} font-mono text-xs`}>{l.target}</td>
                    <td className={`${table.td} text-ink-2`}>{l.note}</td>
                    <td className={`${table.td} text-ink-2`}>{l.created_by_username}, {when(l.created_at)}</td>
                    <td className={`${table.td} text-right`}>
                      {user?.role === 'admin' && (
                        <Button variant="ghost" aria-label={tr('Remove {what}', { what: l.target })} onClick={() => window.confirm(tr('Remove {what} from the allowlist? Requests for targets in this range will be denied unless another entry covers them.', { what: l.target })) && call(() => api(`/api/response/allowlist/${l.id}`, { method: 'DELETE' }))}>
                          <Trash2 className="size-4" aria-hidden />
                        </Button>
                      )}
                    </td>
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
