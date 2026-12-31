import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { FlaskConical, KeyRound, Pencil, Plus, Power, Send, Trash2 } from 'lucide-react'
import { api } from '../api'
import { lang, tr, trServer, type Key } from '../i18n'
import { Badge, Button, Card, EmptyState, ErrorNote, Heads, Loading, field, label, table, type Tone } from '../ui'
import { when } from '../soc'

const EVENTS = ['approval_waiting', 'incident_opened', 'playbook_failed', 'verification_failed'] as const
type Event = (typeof EVENTS)[number]
type Kind = 'telegram' | 'slack' | 'jira'
type Channel = {
  id: string
  name: string
  kind: Kind
  /** Telegram: chat_id. Jira: the other four. Slack: nothing. */
  config: { chat_id?: string; site?: string; email?: string; project?: string; issue_type?: string }
  secret_readable: boolean
  secret_last4: string | null
  enabled: boolean
  events: Event[]
  include_details: boolean
  lang: 'en' | 'id'
  max_per_hour: number
  health: { status: 'ok' | 'error'; at: string; error: string | null } | null
  updated_by_username: string | null
  updated_at: string
}
type Status = 'queued' | 'sending' | 'sent' | 'failed' | 'dropped' | 'held' | 'unknown'
type Sent = {
  id: string
  channel: string
  event: Event | 'held_back'
  incident: number | null
  held: number | null
  status: Status
  attempts: number
  error: string | null
  created_at: string
  next_at: string | null
}
type Data = { encryption_ready: boolean; items: Channel[]; recent: Sent[] }
type Tested = { status: 'ok' | 'error'; error: string | null }

const URL = '/api/settings/notifications'
const EVENT: Record<Event, Key> = {
  approval_waiting: 'A block is waiting for approval',
  incident_opened: 'ARES opened an incident',
  playbook_failed: 'A playbook failed',
  verification_failed: 'Verification of a block failed',
}
const KIND: Record<Kind, { name: string; secret: Key; hint: Key; tested: Key; events: Event[] }> = {
  telegram: {
    name: 'Telegram', secret: 'Bot token', tested: 'Test message sent. Check Telegram.',
    hint: 'From @BotFather in Telegram. How to get both: docs/integrations/notifications.md',
    events: ['approval_waiting', 'playbook_failed', 'verification_failed'],
  },
  slack: {
    name: 'Slack', secret: 'Webhook URL', tested: 'Test message sent. Check Slack.',
    hint: 'Anyone with this URL can post to the channel. How to make one: docs/integrations/notifications.md',
    events: [...EVENTS],
  },
  jira: {
    name: 'Jira', secret: 'API token', tested: 'Login, project and issue type are correct. No issue was created.',
    hint: 'From the Atlassian account settings. How to make one: docs/integrations/notifications.md',
    events: ['incident_opened'],
  },
}
const where = ({ kind, config: x }: Channel) =>
  kind === 'telegram' ? `${tr('Chat ID')}: ${x.chat_id}` : kind === 'jira' ? `${x.site}.atlassian.net · ${x.project} · ${x.issue_type}` : 'hooks.slack.com/…'
const STATUS: Record<Status, [Tone, Key]> = {
  queued: ['neutral', 'Waiting'],
  sending: ['signal', 'Sending'],
  sent: ['ok', 'Sent'],
  failed: ['fail', 'Not sent'],
  dropped: ['neutral', 'Cancelled'],
  held: ['neutral', 'Held back'],
  unknown: ['neutral', 'Uncertain'],
}

/** Health from the last real message or test; never a guess. */
function health(c: Channel): [Tone, Key] {
  if (!c.secret_readable) return ['fail', 'No key']
  if (!c.enabled) return ['neutral', 'Disabled']
  if (!c.health) return ['neutral', 'Not checked yet']
  return c.health.status === 'ok' ? ['ok', 'Healthy'] : ['fail', 'Error']
}

function ChannelForm({ c, encryptionReady, onDone }: { c: Channel | null; encryptionReady: boolean; onDone: (saved: boolean) => void }) {
  const [f, setF] = useState({
    name: c?.name ?? '',
    kind: c?.kind ?? ('telegram' as Kind),
    chat_id: c?.config.chat_id ?? '',
    site: c?.config.site ? `${c.config.site}.atlassian.net` : '',
    email: c?.config.email ?? '',
    project: c?.config.project ?? '',
    issue_type: c?.config.issue_type ?? 'Task',
    secret: '',
    enabled: c?.enabled ?? true,
    events: c?.events ?? KIND.telegram.events,
    include_details: c?.include_details ?? false,
    lang: c?.lang ?? lang,
    max_per_hour: c?.max_per_hour ?? 20,
  })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const set = (patch: Partial<typeof f>) => setF((old) => ({ ...old, ...patch }))
  const kind = KIND[f.kind]
  const title = c ? tr('Edit {name}', { name: c.name }) : tr('New notification channel')

  async function save(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api(c ? `${URL}/${c.id}` : URL, { method: c ? 'PUT' : 'POST', body: JSON.stringify(f) })
      onDone(true)
    } catch (err) {
      setError((err as Error).message)
      setBusy(false)
    }
  }

  return (
    <form onSubmit={save} className="space-y-3 rounded-2 border border-line-2 bg-surface-1 p-4" aria-label={title}>
      <h3 className="font-semibold">{title}</h3>
      <div className="grid gap-3 sm:grid-cols-2">
        <label>
          <span className={label}>{tr('Name')}</span>
          <input className={field} required maxLength={60} autoFocus value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder={tr('e.g. My phone')} />
        </label>
        <label>
          <span className={label}>{tr('Service')}</span>
          <select
            className={field} value={f.kind} disabled={!!c}
            onChange={(e) => { const k = e.target.value as Kind; set({ kind: k, secret: '', events: KIND[k].events }) }}
          >
            {(Object.keys(KIND) as Kind[]).map((k) => <option key={k} value={k}>{KIND[k].name}</option>)}
          </select>
        </label>
        {f.kind === 'jira' && (
          <>
            <label>
              <span className={label}>{tr('Site')}</span>
              <input className={`${field} font-mono text-xs`} required maxLength={100} value={f.site} onChange={(e) => set({ site: e.target.value })} placeholder="example.atlassian.net" />
            </label>
            <label>
              <span className={label}>{tr('Account email')}</span>
              <input className={field} type="email" autoComplete="off" required maxLength={254} value={f.email} onChange={(e) => set({ email: e.target.value })} />
            </label>
            <label>
              <span className={label}>{tr('Project key')}</span>
              <input className={`${field} font-mono text-xs`} required maxLength={32} value={f.project} onChange={(e) => set({ project: e.target.value.toUpperCase() })} placeholder="SOC" />
              <span className="mt-1 block text-xs text-ink-2">{tr('The short code before the issue number, as in SOC-12.')}</span>
            </label>
            <label>
              <span className={label}>{tr('Issue type')}</span>
              <input className={field} required maxLength={60} value={f.issue_type} onChange={(e) => set({ issue_type: e.target.value })} placeholder="Task" />
              <span className="mt-1 block text-xs text-ink-2">{tr('Exactly as Jira shows it, in the language of the site.')}</span>
            </label>
          </>
        )}
        <label className={f.kind === 'telegram' ? '' : 'sm:col-span-2'}>
          <span className={label}>{tr(kind.secret)}</span>
          <input
            className={field} type="password" autoComplete="off" required={!c} maxLength={512} disabled={!encryptionReady} value={f.secret} onChange={(e) => set({ secret: e.target.value })}
            placeholder={!encryptionReady ? tr('Set ENCRYPTION_KEY in .env to store keys') : c ? tr('Leave empty to keep the current key') : ''}
          />
          <span className="mt-1 block text-xs text-ink-2">{tr(kind.hint)}</span>
        </label>
        {f.kind === 'telegram' && (
          <label>
            <span className={label}>{tr('Chat ID')}</span>
            <input className={`${field} font-mono text-xs`} required maxLength={33} value={f.chat_id} onChange={(e) => set({ chat_id: e.target.value })} placeholder="123456789" />
            <span className="mt-1 block text-xs text-ink-2">{tr('Everyone in this chat can read the messages.')}</span>
          </label>
        )}
      </div>
      <fieldset>
        <legend className={label}>{tr('Send a message when')}</legend>
        <div className="grid gap-2 sm:grid-cols-2">
          {EVENTS.map((x) => (
            <label key={x} className="flex items-center gap-2">
              <input type="checkbox" checked={f.events.includes(x)} onChange={(e) => set({ events: e.target.checked ? [...f.events, x] : f.events.filter((y) => y !== x) })} />
              {tr(EVENT[x])}
            </label>
          ))}
        </div>
        {f.kind === 'jira' && <p className="mt-2 text-xs text-ink-2">{tr('One issue per incident: the first event creates it, later ones are added as comments.')}</p>}
      </fieldset>
      <div className="grid gap-3 sm:grid-cols-2">
        <label>
          <span className={label}>{tr('Message language')}</span>
          <select className={field} value={f.lang} onChange={(e) => set({ lang: e.target.value as Channel['lang'] })}>
            <option value="en">English</option>
            <option value="id">Bahasa Indonesia</option>
          </select>
        </label>
        <label>
          <span className={label}>{tr('Most messages per hour')}</span>
          <input className={field} type="number" required min={1} max={100} value={f.max_per_hour} onChange={(e) => set({ max_per_hour: Number(e.target.value) })} />
        </label>
      </div>
      <label className="flex items-start gap-2">
        <input className="mt-1" type="checkbox" checked={f.include_details} onChange={(e) => set({ include_details: e.target.checked })} />
        <span>{tr('Include the IP address and incident title')}<span className="block text-xs text-ink-2">{tr('They then leave this network and are stored by {name}.', { name: kind.name })}</span></span>
      </label>
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={f.enabled} onChange={(e) => set({ enabled: e.target.checked })} />
        {tr('Send notifications to this channel')}
      </label>
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="primary" type="submit" disabled={busy || !encryptionReady || f.events.length === 0}>{tr('Save channel')}</Button>
        <Button type="button" variant="ghost" onClick={() => onDone(false)}>{tr('Cancel')}</Button>
        {f.events.length === 0 && <span role="status" className="text-xs text-sev-medium">{tr('Choose at least one event.')}</span>}
      </div>
    </form>
  )
}

function ChannelCard({ c, locked, onEdit, onChanged }: { c: Channel; locked: boolean; onEdit: () => void; onChanged: () => void }) {
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [tested, setTested] = useState<Tested | null>(null)
  const [tone, text] = health(c)
  const off = !!busy || locked

  async function run(what: string, fn: () => Promise<unknown>) {
    setBusy(what)
    setError('')
    setTested(null)
    try {
      await fn()
      onChanged()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy('')
    }
  }

  return (
    <section className={`flex flex-col rounded-2 border border-line-1 bg-surface-1 p-4 ${c.enabled ? '' : 'opacity-80'}`}>
      <header className="flex items-start justify-between gap-2">
        <h3 className="min-w-0 font-semibold [overflow-wrap:anywhere]">{c.name}</h3>
        <Badge tone={tone}>{tr(text)}</Badge>
      </header>
      <div className="mt-2"><Badge plain>{KIND[c.kind].name}</Badge></div>
      <p className="mt-3 flex items-start gap-1.5 text-xs text-ink-2">
        <Send className="mt-0.5 size-3.5 shrink-0" aria-hidden />
        <span className="font-mono break-all">{where(c)}</span>
      </p>
      <p className="mt-1 flex items-center gap-1.5 text-xs text-ink-2">
        <KeyRound className="size-3.5 shrink-0" aria-hidden />
        {c.secret_readable ? `${c.secret_last4 ? `…${c.secret_last4} · ` : ''}${tr('stored encrypted')}` : tr('stored key cannot be decrypted, so enter it again')}
      </p>
      <ul className="mt-2 list-inside list-disc text-xs text-ink-2">
        {EVENTS.filter((x) => c.events.includes(x)).map((x) => <li key={x}>{tr(EVENT[x])}</li>)}
      </ul>
      <p className="mt-2 text-xs text-ink-2">{c.include_details ? tr('Includes the IP address and incident title') : tr('Without the IP address and incident title')}</p>
      {c.health && !tested && (
        <p className={`mt-1 text-xs ${c.health.status === 'error' ? 'text-state-fail' : 'text-ink-2'}`}>
          {tr('Last checked {at}', { at: when(c.health.at) })}{c.health.error && `: ${trServer(c.health.error)}`}
        </p>
      )}
      {c.updated_by_username && <p className="mt-1 text-xs text-ink-2">{tr('Changed by {name}, {at}', { name: c.updated_by_username, at: when(c.updated_at) })}</p>}
      {tested && (
        <p role="status" className={`mt-2 text-xs ${tested.status === 'ok' ? 'text-state-ok' : 'text-state-fail'}`}>
          {tested.status === 'ok' ? tr(KIND[c.kind].tested) : tr('Test failed: {why}', { why: trServer(tested.error ?? '') })}
        </p>
      )}
      {error && <ErrorNote className="mt-2">{error}</ErrorNote>}
      <div className="mt-auto flex flex-wrap gap-2 pt-3">
        <Button disabled={off || !c.secret_readable} title={c.kind === 'jira' ? tr('Checks the settings without creating an issue') : tr('Sends one fixed sentence, never incident data')} onClick={() => run('test', async () => setTested(await api<Tested>(`${URL}/${c.id}/test`, { method: 'POST', body: '{}' })))}>
          <FlaskConical aria-hidden /> {busy === 'test' ? tr('Testing…') : tr('Test')}
        </Button>
        <Button disabled={off} onClick={onEdit}><Pencil aria-hidden /> {tr('Edit')}</Button>
        <Button disabled={off} onClick={() => run('power', () => api(`${URL}/${c.id}/enabled`, { method: 'PUT', body: JSON.stringify({ enabled: !c.enabled }) }))}>
          <Power aria-hidden /> {c.enabled ? tr('Turn off') : tr('Turn on')}
        </Button>
        <Button
          variant="ghost" disabled={off} aria-label={tr('Delete {name}', { name: c.name })} title={tr('Delete')}
          onClick={() => window.confirm(tr('Delete {name}, its stored token and its message history? This cannot be undone.', { name: c.name })) && run('delete', () => api(`${URL}/${c.id}`, { method: 'DELETE' }))}
        >
          <Trash2 aria-hidden />
        </Button>
      </div>
    </section>
  )
}

function Recent({ list }: { list: Sent[] }) {
  return (
    <details className="mt-4">
      <summary className="cursor-pointer text-sm font-medium">{tr('Recent messages ({n})', { n: list.length })}</summary>
      <div className={`${table.wrap} mt-2`}>
        <table className={table.table}>
          <thead><tr><Heads cols={['Time', 'Channel', 'Message', 'Status', 'Notes']} /></tr></thead>
          <tbody>
            {list.map((n) => {
              const [tone, text] = STATUS[n.status]
              return (
                <tr key={n.id} className={table.tr}>
                  <td className={`${table.td} whitespace-nowrap tabular-nums text-ink-2`}>{when(n.created_at)}</td>
                  <td className={table.td}>{n.channel}</td>
                  <td className={table.td}>{n.event === 'held_back' ? tr('{n} messages were held back', { n: n.held ?? 0 }) : `INC-${n.incident} · ${tr(EVENT[n.event])}`}</td>
                  <td className={table.td}><Badge tone={tone}>{tr(text)}</Badge></td>
                  <td className={`${table.td} text-ink-2`}>
                    {n.error ? trServer(n.error) : '—'}{n.next_at && ` · ${tr('tries again {at}', { at: when(n.next_at) })}`}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </details>
  )
}

/** Admin-only channels for messages that leave ARES. */
export function NotificationSettings({ onChanged }: { onChanged: () => void }) {
  const [data, setData] = useState<Data | null>(null)
  const [error, setError] = useState('')
  /** A channel ID, 'new', or null. One form at a time. */
  const [editing, setEditing] = useState<string | null>(null)
  const load = useCallback(() => {
    api<Data>(URL).then((d) => { setData(d); setError('') }).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])
  const changed = () => { load(); onChanged() }
  const done = (saved: boolean) => { setEditing(null); if (saved) changed() }

  return (
    <Card
      title={tr('Outgoing notifications')}
      action={data && <Button variant="primary" disabled={editing !== null} onClick={() => setEditing('new')}><Plus aria-hidden /> {tr('Add channel')}</Button>}
    >
      <p className="mb-3 text-xs text-ink-2">
        {tr('ARES only sends: nothing done in the chat approves or changes anything here. Every channel that is on receives the events you choose for it. Tokens are encrypted and never shown again. Every change is audited.')}
      </p>
      {data && !data.encryption_ready && (
        <p className="mb-3 rounded-1 bg-sev-medium-tint px-3 py-2 text-xs text-sev-medium">
          {tr('ENCRYPTION_KEY is not set, so API keys cannot be stored here. Generate one with')} <code>openssl rand -base64 32</code>.
        </p>
      )}
      {error && <ErrorNote className="mb-3">{error}</ErrorNote>}
      {!data && !error && <Loading />}
      {editing === 'new' && data && <div className="mb-3"><ChannelForm c={null} encryptionReady={data.encryption_ready} onDone={done} /></div>}
      {data?.items.length === 0 && editing !== 'new' && <EmptyState title={tr('No notification channels yet')} hint={tr('Add one to hear about waiting approvals without opening ARES.')} />}
      <div className="grid gap-3 lg:grid-cols-2 xl:grid-cols-3">
        {data?.items.map((c) => editing === c.id
          ? <div key={c.id} className="lg:col-span-2 xl:col-span-3"><ChannelForm c={c} encryptionReady={data.encryption_ready} onDone={done} /></div>
          : <ChannelCard key={c.id} c={c} locked={editing !== null} onEdit={() => setEditing(c.id)} onChanged={changed} />)}
      </div>
      {data && data.recent.length > 0 && <Recent list={data.recent} />}
    </Card>
  )
}
