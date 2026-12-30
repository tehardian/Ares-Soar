import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Trash2 } from 'lucide-react'
import { ApiError, api } from '../api'
import { useAuth } from '../auth'
import { Badge, Button, Card, DryRun, EmptyState, Loading, PageHeader, field, table, type Tone } from '../ui'
import { incNo, when } from '../soc'

type Check = { name: string; passed: boolean; detail: string }
export type ResponseAction = {
  id: string; incident_id: string; incident_number: number; playbook: string; action: string; target: string
  mode: string; status: string; policy: { request?: Check[]; approval?: Check[] }
  requested_by: string; requested_by_username: string; requested_at: string
  decided_by_username: string | null; decided_at: string | null; decision_note: string
  executed_at: string | null; result: { would_run?: string }; verification: { passed?: boolean; check?: string }
  rolled_back_by_username: string | null; rolled_back_at: string | null
}
type AllowEntry = { id: number; target: string; note: string; created_by_username: string; created_at: string }

const STATUS_TONE: Record<string, Tone> = {
  pending_approval: 'warn', rejected: 'neutral', verified: 'ok', verification_failed: 'fail', rolled_back: 'action', rollback_failed: 'fail',
}

/** A policy denial lists the checks that failed; other errors show their message. */
export function errText(e: unknown) {
  if (e instanceof ApiError && e.error === 'policy_denied') {
    const checks = (e.body as { checks?: Check[] })?.checks ?? []
    return `Policy denied: ${checks.filter((c) => !c.passed).map((c) => `${c.name} (${c.detail})`).join('; ')}`
  }
  return (e as Error).message
}

/** Response actions with the buttons the caller's role allows. Approval is admin-only and four-eyes. */
export function ActionsTable({ items, onChanged, showIncident }: { items: ResponseAction[]; onChanged: () => void; showIncident?: boolean }) {
  const { user } = useAuth()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function act(a: ResponseAction, verb: 'approve' | 'reject' | 'rollback') {
    if (verb === 'reject' && !window.confirm(`Reject the request to block ${a.target}?`)) return
    if (verb === 'rollback' && !window.confirm(`Roll back the block of ${a.target}?`)) return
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
      {error && <p role="alert" className="mb-2 text-danger">{error}</p>}
      <div className={table.wrap}>
        <table className={table.table}>
          <thead><tr>{['Requested', ...(showIncident ? ['Incident'] : []), 'Action', 'Status', ''].map((h) => <th key={h} className={table.th}>{h}</th>)}</tr></thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id} className={table.tr}>
                <td className={`${table.td} whitespace-nowrap text-muted tabular-nums`}>{when(a.requested_at)}<span className="block text-xs">by {a.requested_by_username}</span></td>
                {showIncident && <td className={table.td}><Link to={`/incidents/${a.incident_id}`} className="text-action-text hover:underline">{incNo(a.incident_number)}</Link></td>}
                <td className={`${table.td} max-w-64`}>
                  <span className="flex flex-wrap items-center gap-2"><span className="font-mono text-xs">block {a.target}</span><DryRun /></span>
                  {a.result.would_run && <p className="mt-0.5 truncate font-mono text-xs text-muted" title={a.result.would_run}>would run: {a.result.would_run}</p>}
                </td>
                <td className={table.td}>
                  <Badge tone={STATUS_TONE[a.status] ?? 'neutral'}>{a.status.replace('_', ' ')}</Badge>
                  <div className="text-xs text-muted">
                    {a.verification.passed !== undefined && <p>verification {a.verification.passed ? 'passed' : 'FAILED'}</p>}
                    {a.decided_by_username && <p>{a.status === 'rejected' ? 'rejected' : 'approved'} by {a.decided_by_username}</p>}
                    {a.rolled_back_by_username && <p>rolled back by {a.rolled_back_by_username}</p>}
                  </div>
                </td>
                <td className={`${table.td} whitespace-nowrap text-right`}>
                  {a.status === 'pending_approval' && user?.role === 'admin' && (
                    <>
                      {a.requested_by !== user.id && <Button disabled={busy} onClick={() => act(a, 'approve')}>Approve</Button>}
                      <Button variant="ghost" disabled={busy} onClick={() => act(a, 'reject')}>Reject</Button>
                    </>
                  )}
                  {(a.status === 'verified' || a.status === 'rollback_failed') && user?.role === 'admin' && (
                    <Button variant="ghost" disabled={busy} onClick={() => act(a, 'rollback')}>Roll back</Button>
                  )}
                </td>
              </tr>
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
    <Card title="Response">
      {canWrite && ips.length > 0 && (
        <form onSubmit={submit} className="mb-3 flex gap-2">
          <select className={field} value={target || ips[0]} onChange={(e) => setTarget(e.target.value)} aria-label="Target IP">
            {ips.map((ip) => <option key={ip}>{ip}</option>)}
          </select>
          <Button variant="primary" type="submit" disabled={busy} className="whitespace-nowrap">Request block (dry run)</Button>
        </form>
      )}
      <div className="mb-3"><DryRun>Nothing outside ARES changes. Requires an allowlisted target and approval by a second admin; the result is verified before it counts.</DryRun></div>
      {error && <p role="alert" className="mb-2 text-danger">{error}</p>}
      {!items && !error && <Loading />}
      {items && items.length === 0 && <EmptyState title="No response actions" />}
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
      <PageHeader title="Response Center" subtitle="Policy-checked, approved and verified response actions (dry run)" />
      {error && <p role="alert" className="text-danger">{error}</p>}
      <Card title={actions ? `Awaiting approval (${pending.length})` : 'Awaiting approval'}>
        {!actions ? !error && <Loading /> : pending.length === 0 ? <EmptyState title="Nothing awaiting approval" /> : <ActionsTable items={pending} onChanged={load} showIncident />}
      </Card>
      <Card title="All actions">
        {!actions ? (
          !error && <Loading />
        ) : actions.length === 0 ? (
          <EmptyState title="No response actions yet" hint="Request one from an incident's Response card." />
        ) : (
          <ActionsTable items={actions} onChanged={load} showIncident />
        )}
      </Card>
      <Card title="Target allowlist">
        <p className="mb-3 text-xs text-muted">A response may only target addresses inside these ranges. IPv4 /16 or narrower, IPv6 /48 or narrower.</p>
        {user?.role === 'admin' && (
          <form
            className="mb-3 flex gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              call(() => api('/api/response/allowlist', { method: 'POST', body: JSON.stringify({ target, note }) })).then((ok) => { if (ok) { setTarget(''); setNote('') } })
            }}
          >
            <input className={field} placeholder="IP or CIDR, e.g. 198.51.100.0/24" value={target} onChange={(e) => setTarget(e.target.value)} required aria-label="Allowlist target" />
            <input className={field} placeholder="Note" value={note} onChange={(e) => setNote(e.target.value)} aria-label="Note" />
            <Button variant="primary" type="submit">Add</Button>
          </form>
        )}
        {!allow && !error && <Loading />}
        {allow && allow.length === 0 && <EmptyState title="Allowlist is empty" hint="Every response request is denied until an admin adds a range." />}
        {allow && allow.length > 0 && (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead><tr>{['Target', 'Note', 'Added', ''].map((h) => <th key={h} className={table.th}>{h}</th>)}</tr></thead>
              <tbody>
                {allow.map((l) => (
                  <tr key={l.id} className={table.tr}>
                    <td className={`${table.td} font-mono text-xs`}>{l.target}</td>
                    <td className={`${table.td} text-muted`}>{l.note}</td>
                    <td className={`${table.td} text-muted`}>{l.created_by_username}, {when(l.created_at)}</td>
                    <td className={`${table.td} text-right`}>
                      {user?.role === 'admin' && (
                        <Button variant="ghost" aria-label={`Remove ${l.target}`} onClick={() => window.confirm(`Remove ${l.target} from the allowlist? Requests for targets in this range will be denied unless another entry covers them.`) && call(() => api(`/api/response/allowlist/${l.id}`, { method: 'DELETE' }))}>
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
