import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { ArrowDown, ArrowUp, Plus, Sparkles, Trash2 } from 'lucide-react'
import { api } from '../api'
import { lang, tr, trServer, trState, type Key } from '../i18n'
import { useAuth } from '../auth'
import { errText } from './Response'
import { Badge, Button, Card, DryRun, EmptyState, ErrorNote, Heads, Loading, PageHeader, field, label, table, type Tone } from '../ui'
import { SEVERITIES, incNo, when } from '../soc'

type Step =
  | { type: 'enrich' | 'ai_summary' | 'shuffle' }
  | { type: 'condition'; field: 'severity' | 'verdict'; at_least: string }
  | { type: 'block_ip'; target: 'chosen' | 'ai' }
type StepType = Step['type']
type Service = { ready: boolean; to: string[] }
type Services = Record<'enrich' | 'ai' | 'shuffle', Service>
type Playbook = {
  id: string; name: string; description: string; steps: Step[]; enabled: boolean
  updated_at: string; updated_by_username: string; runs: number; completed: number
  /** ARES starts it on the incidents it opens. */
  automatic: boolean
}
type RunStep = {
  step: Step; status: string; attempts: number; error: string | null; action_id: string | null; finished_at: string | null
  result: { ips?: { ip: string; verdict: string; provider: string }[]; found?: string; reason?: string; target?: string; model?: string; execution_id?: string | null }
}
export type Run = {
  id: string; playbook_id: string; playbook_name: string; incident_id: string; incident_number: number; target: string | null
  status: string; started_by: string | null; started_by_username: string; chosen_by_username: string | null; started_at: string; ended_at: string | null; steps: RunStep[]
}

const MAX_STEPS = 10
const STEP_LABEL: Record<StepType, Key> = {
  enrich: 'Look up IPs in threat intel',
  condition: 'Continue only if…',
  ai_summary: 'Write an AI summary',
  shuffle: 'Send to Shuffle',
  block_ip: 'Request a block (dry run)',
}
const NEW_STEP: Record<StepType, Step> = {
  enrich: { type: 'enrich' },
  condition: { type: 'condition', field: 'severity', at_least: 'high' },
  ai_summary: { type: 'ai_summary' },
  shuffle: { type: 'shuffle' },
  block_ip: { type: 'block_ip', target: 'chosen' },
}
const EXAMPLE: Step[] = [
  { type: 'condition', field: 'severity', at_least: 'high' }, { type: 'enrich' }, { type: 'ai_summary' }, { type: 'block_ip', target: 'chosen' },
]
const VERDICTS = ['suspicious', 'malicious']

function stepText(s: Step): string {
  if (s.type === 'condition') {
    return tr(s.field === 'severity' ? 'Continue only if severity is at least {level}' : 'Continue only if an IP is rated at least {level}', { level: trServer(s.at_least) })
  }
  if (s.type === 'block_ip') return tr(s.target === 'ai' ? 'Request a block of the IP the AI proposes (dry run)' : 'Request a block of the chosen IP (dry run)')
  return tr(STEP_LABEL[s.type])
}

/** Where the steps of a playbook send incident data, or that they cannot. */
export function Destinations({ steps, services }: { steps: Step[]; services: Services }) {
  return [...new Set(steps.map(serviceOf).filter((s) => s !== null))].map((s) => (
    <p key={s} className="text-xs break-words text-ink-2">
      {services[s].ready
        ? tr('{service}: data from this incident goes to {to}', { service: tr(SERVICE_LABEL[s]), to: services[s].to.join(', ') })
        : <span className="text-state-fail">{tr('{service} is not set up, so its step will fail.', { service: tr(SERVICE_LABEL[s]) })}</span>}
    </p>
  ))
}

export const StepList = ({ steps }: { steps: Step[] }) => <ol className="list-decimal pl-5 text-ink-2">{steps.map((s, i) => <li key={i}>{stepText(s)}</li>)}</ol>

/** The outside service a step sends incident data to, if any. */
function serviceOf(s: Step): keyof Services | null {
  if (s.type === 'enrich' || s.type === 'shuffle') return s.type
  return s.type === 'ai_summary' || (s.type === 'block_ip' && s.target === 'ai') ? 'ai' : null
}
const SERVICE_LABEL: Record<keyof Services, Key> = { enrich: 'Threat intel', ai: 'AI analyst', shuffle: 'Shuffle' }

export const usePlaybooks = () => {
  const [data, setData] = useState<{ items: Playbook[]; services: Services } | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    api<{ items: Playbook[]; services: Services }>('/api/playbooks').then((r) => { setData(r); setError('') }).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])
  return { data, error, load }
}

// ---------- playbooks page ----------

type Draft = Pick<Playbook, 'name' | 'description' | 'steps' | 'enabled'> & { id?: string; automatic?: boolean; ai?: { note: string } }

/** An admin's words in, a filled editor out. Nothing is saved until the admin does it. */
function AskAi({ service, onDraft, onClose }: { service: Service; onDraft: (d: Draft) => void; onClose: () => void }) {
  const [request, setRequest] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [note, setNote] = useState('')

  async function ask(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    setNote('')
    try {
      const r = await api<Pick<Playbook, 'name' | 'description' | 'steps'> & { note: string }>('/api/playbooks/draft', { method: 'POST', body: JSON.stringify({ request, lang }) })
      if (r.steps.length) return onDraft({ name: r.name, description: r.description, steps: r.steps, enabled: true, ai: { note: r.note } })
      setNote(r.note)
    } catch (err) {
      setError(errText(err))
    }
    setBusy(false)
  }

  return (
    <Card title={tr('Create with AI')}>
      <form onSubmit={ask} className="space-y-3">
        <label className="block"><span className={label}>{tr('What should the playbook do?')}</span>
          <textarea className={field} rows={3} value={request} maxLength={1000} required autoFocus disabled={busy} onChange={(e) => setRequest(e.target.value)} placeholder={tr('Example: if the incident is severe, write a summary, then request a block of its IP')} />
        </label>
        {service.ready
          ? <p className="text-xs break-words text-ink-2">{tr('Sends only this text to {to}, never incident data. You check the steps before saving.', { to: service.to.join(', ') })}</p>
          : <p className="text-state-fail">{tr('AI analyst not configured')}</p>}
        {note && <p role="status" className="rounded-1 border border-dashed border-line-2 p-2 whitespace-pre-wrap break-words">{tr('The AI found no fitting steps')}: {note}</p>}
        {error && <ErrorNote>{error}</ErrorNote>}
        <div className="flex gap-2">
          <Button variant="primary" type="submit" disabled={busy || !service.ready || !request.trim()}><Sparkles aria-hidden /> {busy ? tr('Working…') : tr('Draft the steps')}</Button>
          <Button type="button" variant="ghost" onClick={onClose}>{tr('Cancel')}</Button>
        </div>
      </form>
    </Card>
  )
}

function Editor({ draft, onDone }: { draft: Draft; onDone: (saved: boolean) => void }) {
  const [d, setD] = useState(draft)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const setStep = (i: number, s: Step) => setD({ ...d, steps: d.steps.map((x, n) => (n === i ? s : x)) })
  const move = (i: number, by: number) => {
    const steps = [...d.steps]
    ;[steps[i], steps[i + by]] = [steps[i + by], steps[i]]
    setD({ ...d, steps })
  }
  const hasBlock = d.steps.some((s) => s.type === 'block_ip')

  async function save(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      const body = JSON.stringify({ name: d.name, description: d.description, steps: d.steps, enabled: d.enabled })
      await api(d.id ? `/api/playbooks/${d.id}` : '/api/playbooks', { method: d.id ? 'PUT' : 'POST', body })
      onDone(true)
    } catch (err) {
      setError((err as Error).message)
      setBusy(false)
    }
  }

  return (
    <Card title={d.id ? tr('Edit playbook') : tr('New playbook')}>
      <form onSubmit={save} className="space-y-4">
        {d.ai && (
          <div className="rounded-1 border border-dashed border-line-2 p-2">
            <p className="flex flex-wrap items-center gap-2"><Badge tone="warn">{tr('AI draft · not saved')}</Badge> {tr('Check each step, change what is wrong, then save.')}</p>
            {d.ai.note && <p className="mt-1 whitespace-pre-wrap break-words text-ink-2">{tr('Not covered')}: {d.ai.note}</p>}
          </div>
        )}
        {d.automatic && <p role="status" className="rounded-1 bg-sev-medium-tint px-3 py-2 text-xs text-sev-medium">{tr('ARES starts this playbook by itself on new automatic incidents. Your changes apply to the next one, without anyone clicking.')}</p>}
        <div className="grid gap-4 sm:grid-cols-2">
          <label><span className={label}>{tr('Name')}</span><input className={field} value={d.name} maxLength={80} required autoFocus onChange={(e) => setD({ ...d, name: e.target.value })} /></label>
          <label><span className={label}>{tr('Description')}</span><input className={field} value={d.description} maxLength={500} onChange={(e) => setD({ ...d, description: e.target.value })} /></label>
        </div>
        <div>
          <p className={label}>{tr('Steps, in order')}</p>
          {d.steps.length === 0 && <EmptyState title={tr('No steps yet')} hint={tr('Add at least one step below.')} />}
          <ol className="space-y-2">
            {d.steps.map((s, i) => (
              <li key={i} className="flex flex-wrap items-center gap-2 rounded-1 border border-line-1 bg-surface-2 p-2">
                <span className="w-5 text-right font-mono text-xs text-ink-2">{i + 1}</span>
                <span className="min-w-40 flex-1">{tr(STEP_LABEL[s.type])}</span>
                {s.type === 'condition' && (
                  <span className="flex gap-2">
                    <select className={`${field} min-w-48`} value={s.field} aria-label={tr('What to check')} onChange={(e) => setStep(i, e.target.value === 'severity' ? { ...s, field: 'severity', at_least: 'high' } : { ...s, field: 'verdict', at_least: 'suspicious' })}>
                      <option value="severity">{tr('incident severity')}</option>
                      <option value="verdict">{tr('worst IP verdict')}</option>
                    </select>
                    <select className={field} value={s.at_least} aria-label={tr('At least')} onChange={(e) => setStep(i, { ...s, at_least: e.target.value })}>
                      {(s.field === 'severity' ? SEVERITIES : VERDICTS).map((v) => <option key={v} value={v}>≥ {trServer(v)}</option>)}
                    </select>
                  </span>
                )}
                {s.type === 'block_ip' && (
                  <span>
                    <select className={field} value={s.target} aria-label={tr('Who picks the IP')} onChange={(e) => setStep(i, { ...s, target: e.target.value as 'chosen' | 'ai' })}>
                      <option value="chosen">{tr('IP chosen at the start')}</option>
                      <option value="ai">{tr('IP proposed by the AI')}</option>
                    </select>
                  </span>
                )}
                <span className="flex">
                  <Button type="button" variant="ghost" disabled={i === 0} aria-label={tr('Move step {n} up', { n: i + 1 })} onClick={() => move(i, -1)}><ArrowUp aria-hidden /></Button>
                  <Button type="button" variant="ghost" disabled={i === d.steps.length - 1} aria-label={tr('Move step {n} down', { n: i + 1 })} onClick={() => move(i, 1)}><ArrowDown aria-hidden /></Button>
                  <Button type="button" variant="ghost" aria-label={tr('Remove step {n}', { n: i + 1 })} onClick={() => setD({ ...d, steps: d.steps.filter((_, n) => n !== i) })}><Trash2 aria-hidden /></Button>
                </span>
              </li>
            ))}
          </ol>
          <div className="mt-3 flex flex-wrap gap-2">
            {(Object.keys(STEP_LABEL) as StepType[]).map((t) => (
              <Button key={t} type="button" disabled={d.steps.length >= MAX_STEPS || (t === 'block_ip' && hasBlock)} onClick={() => setD({ ...d, steps: [...d.steps, NEW_STEP[t]] })}>
                <Plus aria-hidden /> {tr(STEP_LABEL[t])}
              </Button>
            ))}
          </div>
          <p className="mt-2 text-xs text-ink-2">{tr('Up to 10 steps, at most one block. A block always waits for an admin in the Response Center.')}</p>
        </div>
        <label className="flex items-center gap-2"><input type="checkbox" checked={d.enabled} onChange={(e) => setD({ ...d, enabled: e.target.checked })} /> {tr('Enabled: can be started from an incident')}</label>
        {error && <ErrorNote>{error}</ErrorNote>}
        <div className="flex gap-2">
          <Button variant="primary" type="submit" disabled={busy || d.steps.length === 0}>{tr('Save')}</Button>
          <Button type="button" variant="ghost" onClick={() => onDone(false)}>{tr('Cancel')}</Button>
        </div>
      </form>
    </Card>
  )
}

export function Playbooks() {
  const { user } = useAuth()
  const { data, error, load } = usePlaybooks()
  const [draft, setDraft] = useState<Draft | null>(null)
  const [asking, setAsking] = useState(false)
  const [actError, setActError] = useState('')
  const admin = user?.role === 'admin'
  const blank: Draft = { name: '', description: '', steps: [], enabled: true }
  const example: Draft = { ...blank, name: tr('Investigate a brute force'), steps: EXAMPLE }

  async function archive(p: Playbook) {
    if (!window.confirm(tr('Archive {name}? It can no longer be started. Runs in progress continue.', { name: p.name }))) return
    setActError('')
    try {
      await api(`/api/playbooks/${p.id}/archive`, { method: 'POST', body: '{}' })
      load()
    } catch (e) {
      setActError((e as Error).message)
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title={tr('Playbooks')}
        subtitle={tr('Steps ARES carries out in order on an incident. Start one from the incident page.')}
        actions={admin && !draft && !asking && (
          <>
            {data && <Button onClick={() => setAsking(true)}><Sparkles aria-hidden /> {tr('Create with AI')}</Button>}
            <Button onClick={() => setDraft(example)}>{tr('Start from the example')}</Button>
            <Button variant="primary" onClick={() => setDraft(blank)}><Plus aria-hidden /> {tr('New playbook')}</Button>
          </>
        )}
      />
      {(error || actError) && <ErrorNote>{error || actError}</ErrorNote>}
      {user && !admin && <p className="text-ink-2">{tr('Only admins create and change playbooks. You are signed in as {name}.', { name: user.username })}</p>}
      {asking && data && <AskAi service={data.services.ai} onClose={() => setAsking(false)} onDraft={(d) => { setAsking(false); setDraft(d) }} />}
      {draft && <Editor key={draft.id ?? draft.name} draft={draft} onDone={(saved) => { setDraft(null); if (saved) load() }} />}
      <Card flush>
        {!data ? (
          !error && <Loading />
        ) : data.items.length === 0 ? (
          <EmptyState title={tr('No playbooks defined')} hint={admin ? tr('Create one, or start from the example.') : tr('An admin can create one here.')} />
        ) : (
          <div className={table.flush}>
            <table className={table.table}>
              <thead><tr><Heads cols={['Playbook', 'Steps', 'Status', 'Runs', 'Completed', '']} /></tr></thead>
              <tbody>
                {data.items.map((p) => (
                  <tr key={p.id} className={table.tr}>
                    <td className={`${table.td} min-w-48 align-top`}>
                      <p className="font-medium break-words">{p.name}</p>
                      {p.description && <p className="text-ink-2 break-words">{p.description}</p>}
                      <p className="text-xs text-ink-2">{tr('changed by {name}', { name: p.updated_by_username })}, {when(p.updated_at)}</p>
                    </td>
                    <td className={`${table.td} min-w-72 align-top`}><ol className="list-decimal pl-5">{p.steps.map((s, i) => <li key={i}>{stepText(s)}</li>)}</ol></td>
                    <td className={`${table.td} align-top`}><Badge tone={p.enabled ? 'ok' : 'neutral'}>{p.enabled ? tr('enabled') : tr('disabled')}</Badge>{p.automatic && <> <Badge plain>{tr('automatic')}</Badge></>}</td>
                    <td className={`${table.td} ${table.mono} align-top`}>{p.runs}</td>
                    <td className={`${table.td} ${table.mono} align-top`}>{p.completed}</td>
                    <td className={`${table.td} text-right align-top whitespace-nowrap`}>
                      {admin && (
                        <>
                          <Button variant="ghost" onClick={() => { setAsking(false); setDraft(p); window.scrollTo(0, 0) }}>{tr('Edit')}</Button>
                          <Button variant="ghost" onClick={() => archive(p)}>{tr('Archive')}</Button>
                        </>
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

// ---------- runs ----------

const TONE: Record<string, Tone> = {
  queued: 'action', running: 'action', waiting_approval: 'warn', completed: 'ok', stopped: 'neutral', failed: 'fail', cancelled: 'neutral',
  pending: 'neutral', waiting: 'warn', done: 'ok', interrupted: 'fail',
}
const UNFINISHED = ['queued', 'running', 'waiting_approval']

/** Runs from `path`, asked for again every few seconds while one is unfinished. */
export function useRuns(path: string, version?: unknown) {
  const [runs, setRuns] = useState<Run[] | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    api<{ items: Run[] }>(path).then((r) => { setRuns(r.items); setError('') }).catch((e) => setError(e.message))
  }, [path])
  useEffect(load, [load, version])
  const live = runs?.some((r) => UNFINISHED.includes(r.status)) ?? false
  useEffect(() => {
    if (!live) return
    const t = setInterval(load, 3000)
    return () => clearInterval(t)
  }, [live, load])
  return { runs, error, load }
}

function StepResult({ s, automatic }: { s: RunStep; automatic: boolean }) {
  const staff = useAuth().user?.role !== 'read_only'
  const r = s.result
  return (
    <>
      {r.ips?.map((i) => <p key={i.ip}><span className="font-mono">{i.ip}</span>: {trServer(i.verdict)} ({i.provider})</p>)}
      {r.ips?.length === 0 && <p>{tr('no public IP to look up')}</p>}
      {r.found && <p>{tr('found: {what}', { what: trServer(r.found) })}</p>}
      {r.reason && <p className="whitespace-pre-wrap">{trServer(r.reason)}</p>}
      {r.target && <p className="font-mono">{r.target}</p>}
      {s.status === 'waiting' && <p>{automatic ? tr('Waiting for an admin in the') : tr('Waiting for a second admin in the')} {staff ? <Link to="/response" className="text-action-text hover:underline">{tr('Response Center')}</Link> : tr('Response Center')}</p>}
      {s.error && <p className="text-state-fail">{trServer(s.error)}</p>}
      {s.status === 'interrupted' && <p>{tr('It may have finished in part. Check before you retry.')}</p>}
    </>
  )
}

export function RunList({ runs, onChanged, showIncident, canWrite = true }: { runs: Run[]; onChanged: () => void; showIncident?: boolean; canWrite?: boolean }) {
  const { user } = useAuth()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const may = canWrite && user?.role !== 'read_only'

  async function act(r: Run, verb: 'retry' | 'cancel') {
    if (verb === 'cancel' && !window.confirm(tr('Cancel this run? A step in progress still finishes, and a block request already made stays in the Response Center.'))) return
    setBusy(true)
    setError('')
    try {
      await api(`/api/playbook-runs/${r.id}/${verb}`, { method: 'POST', body: '{}' })
      onChanged()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-3">
      {error && <ErrorNote>{error}</ErrorNote>}
      {runs.map((r) => (
        <article key={r.id} className="rounded-2 border border-line-1 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="min-w-0 font-medium break-words">{r.playbook_name}</h3>
            <Badge tone={TONE[r.status]}>{trState(r.status)}</Badge>
            {showIncident && <Link to={`/incidents/${r.incident_id}`} className="text-action-text hover:underline">{incNo(r.incident_number)}</Link>}
            <span className="text-xs text-ink-2">{tr('by {name}', { name: r.started_by_username })}{r.chosen_by_username && ` (${tr('playbook chosen by {name}', { name: r.chosen_by_username })})`} · {when(r.started_at)}</span>
            <span className="ml-auto flex">
              {may && r.status === 'failed' && r.started_by === user?.id && <Button disabled={busy} onClick={() => act(r, 'retry')}>{tr('Retry from the failed step')}</Button>}
              {may && UNFINISHED.includes(r.status) && <Button variant="ghost" disabled={busy} onClick={() => act(r, 'cancel')}>{tr('Cancel run')}</Button>}
            </span>
          </div>
          <ol className="mt-2 space-y-1">
            {r.steps.map((s, i) => (
              <li key={i} className="flex gap-2">
                <span className="w-5 shrink-0 text-right font-mono text-xs leading-5 text-ink-2">{i + 1}</span>
                <span className="min-w-0 flex-1">
                  <span className="flex flex-wrap items-center gap-2">{stepText(s.step)} <Badge tone={TONE[s.status]}>{trState(s.status)}</Badge></span>
                  <span className="block text-xs break-words text-ink-2"><StepResult s={s} automatic={!r.started_by} /></span>
                </span>
              </li>
            ))}
          </ol>
        </article>
      ))}
    </div>
  )
}

/** Playbook card on an incident: start one and follow its steps. */
export function IncidentPlaybooks({ id, canWrite, version, onChanged }: { id: string; canWrite: boolean; version: unknown; onChanged: () => void }) {
  const { data, error: listError } = usePlaybooks()
  const { runs, error: runsError, load } = useRuns(`/api/incidents/${id}/playbook-runs`, version)
  const [chosen, setChosen] = useState('')
  const [target, setTarget] = useState('')
  const [targets, setTargets] = useState<{ items: string[]; reason: string | null } | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  // The rest of the page shows what the steps did, so it follows each change.
  const progress = runs && JSON.stringify(runs.map((r) => [r.id, r.status, r.steps.map((s) => s.status)]))
  const seen = useRef<string | null>(null)
  useEffect(() => {
    if (progress && seen.current && seen.current !== progress) onChanged()
    seen.current = progress ?? seen.current
  }, [progress, onChanged])

  const usable = data?.items.filter((p) => p.enabled) ?? []
  const pb = usable.find((p) => p.id === chosen) ?? usable[0]
  const needsTarget = pb?.steps.some((s) => s.type === 'block_ip' && s.target === 'chosen') ?? false
  useEffect(() => {
    if (canWrite && needsTarget) api<{ items: string[]; reason: string | null }>(`/api/incidents/${id}/playbook-targets`).then(setTargets).catch((e) => setError(e.message))
  }, [canWrite, needsTarget, id, version])
  const ip = targets?.items.includes(target) ? target : targets?.items[0]
  const running = runs?.some((r) => r.playbook_id === pb?.id && UNFINISHED.includes(r.status)) ?? false

  async function start(e: FormEvent) {
    e.preventDefault()
    if (!pb) return
    setBusy(true)
    setError('')
    try {
      await api(`/api/incidents/${id}/playbook-runs`, { method: 'POST', body: JSON.stringify({ playbook_id: pb.id, target: needsTarget ? ip : null, lang }) })
      load()
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const shownError = error || listError || runsError
  return (
    <Card title={tr('Playbook')}>
      {shownError && <ErrorNote className="mb-3">{shownError}</ErrorNote>}
      {canWrite && data && !pb && <EmptyState title={tr('No playbook to start')} hint={<Link to="/playbooks" className="text-action-text hover:underline">{tr('Playbooks')}</Link>} />}
      {canWrite && data && pb && (
        <form onSubmit={start} className="mb-4 space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <label className="min-w-48 flex-1"><span className={label}>{tr('Playbook')}</span>
              <select className={field} value={pb.id} onChange={(e) => setChosen(e.target.value)}>{usable.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
            </label>
            {needsTarget && !!targets?.items.length && (
              <label className="min-w-40"><span className={label}>{tr('Target IP')}</span>
                <select className={`${field} font-mono text-xs`} value={ip} onChange={(e) => setTarget(e.target.value)}>{targets.items.map((t) => <option key={t}>{t}</option>)}</select>
              </label>
            )}
            <Button variant="primary" type="submit" disabled={busy || running || (needsTarget && !ip)}>{tr('Start playbook')}</Button>
          </div>
          <StepList steps={pb.steps} />
          {needsTarget && targets?.reason && <p className="text-state-fail">{tr('Cannot start')}: {trServer(targets.reason)}</p>}
          <Destinations steps={pb.steps} services={data.services} />
          {pb.steps.some((s) => s.type === 'block_ip') && <DryRun>{tr('Nothing outside ARES is blocked. The run waits until a second admin approves the request.')}</DryRun>}
        </form>
      )}
      {!runs ? !runsError && <Loading /> : runs.length === 0 ? <EmptyState title={tr('No playbook has run on this incident')} /> : <RunList runs={runs} canWrite={canWrite} onChanged={load} />}
    </Card>
  )
}
