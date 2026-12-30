import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { FlaskConical, KeyRound, Pencil, Plus, Send, Star, Trash2 } from 'lucide-react'
import { api } from '../api'
import { Badge, Button, Card, EmptyState, ErrorNote, Loading, field, label, type Tone } from '../ui'
import { when } from '../soc'

type Provider = 'anthropic' | 'openai'
type Profile = {
  id: string
  name: string
  provider: Provider
  model: string
  base_url: string
  base_url_overridden: boolean
  effort: string | null
  instructions: string | null
  key_source: 'ares' | 'unreadable' | 'none'
  key_last4: string | null
  is_active: boolean
  health: { status: 'ok' | 'error'; at: string; error: string | null } | null
  updated_by_username: string | null
  updated_at: string
}
type Data = {
  encryption_ready: boolean
  env: { model: string; base_url: string; key_last4: string | null } | null
  items: Profile[]
}
type Tested = { status: 'ok' | 'error'; error: string | null; model: string | null }

const PROVIDER: Record<Provider, { label: string; url: string; model: string }> = {
  anthropic: { label: 'Anthropic', url: 'https://api.anthropic.com', model: 'claude-opus-5-6' },
  openai: { label: 'OpenAI-compatible', url: 'https://api.openai.com/v1', model: 'model ID from the provider' },
}
const EFFORTS = ['low', 'medium', 'high', 'xhigh', 'max']

const blocked = (p: Profile) => p.key_source === 'unreadable' || (p.provider === 'anthropic' && p.key_source === 'none')

/** Health from the last real summary or test; never a guess. */
function health(p: Profile): [Tone, string] {
  if (blocked(p)) return ['neutral', 'No key']
  if (!p.health) return ['neutral', 'Not checked yet']
  return p.health.status === 'ok' ? ['ok', 'Healthy'] : ['fail', 'Error']
}

function ProfileForm({ p, encryptionReady, onDone }: { p: Profile | null; encryptionReady: boolean; onDone: (saved: boolean) => void }) {
  const [f, setF] = useState({
    name: p?.name ?? '',
    provider: p?.provider ?? ('anthropic' as Provider),
    model: p?.model ?? PROVIDER.anthropic.model,
    base_url: p?.base_url_overridden ? p.base_url : '',
    effort: p?.effort ?? '',
    instructions: p?.instructions ?? '',
    api_key: '',
    clear_key: false,
  })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const set = (patch: Partial<typeof f>) => setF((old) => ({ ...old, ...patch }))
  const hasKey = !!p && p.key_source !== 'none'

  async function save(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api(p ? `/api/settings/llm/${p.id}` : '/api/settings/llm', { method: p ? 'PUT' : 'POST', body: JSON.stringify(f) })
      onDone(true)
    } catch (err) {
      setError((err as Error).message)
      setBusy(false)
    }
  }

  return (
    <form onSubmit={save} className="space-y-3 rounded-2 border border-line-2 bg-surface-1 p-4" aria-label={p ? `Edit ${p.name}` : 'New profile'}>
      <h3 className="font-semibold">{p ? `Edit ${p.name}` : 'New profile'}</h3>
      <div className="grid gap-3 sm:grid-cols-2">
        <label>
          <span className={label}>Name</span>
          <input className={field} required maxLength={60} autoFocus value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder="e.g. Claude main" />
        </label>
        <label>
          <span className={label}>Provider</span>
          <select
            className={field} value={f.provider}
            onChange={(e) => {
              const provider = e.target.value as Provider
              // A model ID belongs to its provider, so it does not carry over.
              set({ provider, model: provider === 'anthropic' ? PROVIDER.anthropic.model : '', base_url: '' })
            }}
          >
            {Object.entries(PROVIDER).map(([v, x]) => <option key={v} value={v}>{x.label}</option>)}
          </select>
        </label>
        <label>
          <span className={label}>Model</span>
          <input className={`${field} font-mono text-xs`} required maxLength={200} value={f.model} onChange={(e) => set({ model: e.target.value })} placeholder={PROVIDER[f.provider].model} />
        </label>
        <label>
          <span className={label}>Effort</span>
          <select className={field} value={f.effort} onChange={(e) => set({ effort: e.target.value })}>
            <option value="">Model default</option>
            {EFFORTS.map((x) => <option key={x}>{x}</option>)}
          </select>
        </label>
        <label className="sm:col-span-2">
          <span className={label}>Base URL</span>
          <input className={`${field} font-mono text-xs`} value={f.base_url} onChange={(e) => set({ base_url: e.target.value })} placeholder={PROVIDER[f.provider].url} />
          <span className="mt-1 block text-xs text-ink-2">
            {f.provider === 'openai'
              ? 'DeepSeek: https://api.deepseek.com. Local Ollama: http://127.0.0.1:11434/v1. Incident data is sent to this address.'
              : 'Leave empty for Anthropic. Incident data is sent to this address.'}
          </span>
        </label>
        <label className="sm:col-span-2">
          <span className={label}>API key{f.provider === 'openai' && ' (optional for local models)'}</span>
          <input
            className={field} type="password" autoComplete="off" value={f.api_key} disabled={!encryptionReady || f.clear_key}
            onChange={(e) => set({ api_key: e.target.value })}
            placeholder={!encryptionReady ? 'Set ENCRYPTION_KEY in .env to store keys' : hasKey ? 'Leave empty to keep the current key' : ''}
          />
        </label>
        {hasKey && (
          <label className="flex items-center gap-2 text-xs text-ink-2 sm:col-span-2">
            <input type="checkbox" checked={f.clear_key} onChange={(e) => set({ clear_key: e.target.checked, api_key: '' })} />
            Remove the stored key when saving
          </label>
        )}
        <label className="sm:col-span-2">
          <span className={label}>Extra instructions</span>
          <textarea className={field} rows={3} maxLength={2000} value={f.instructions} onChange={(e) => set({ instructions: e.target.value })} placeholder="e.g. Tulis dalam Bahasa Indonesia." />
          <span className="mt-1 block text-xs text-ink-2">Added after ARES's built-in safety instructions, which cannot be changed.</span>
        </label>
      </div>
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="flex gap-2">
        <Button variant="primary" type="submit" disabled={busy}>Save profile</Button>
        <Button type="button" variant="ghost" onClick={() => onDone(false)}>Cancel</Button>
      </div>
    </form>
  )
}

function ProfileCard({ p, env, locked, onEdit, onChanged }: { p: Profile; env: boolean; locked: boolean; onEdit: () => void; onChanged: () => void }) {
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [tested, setTested] = useState<Tested | null>(null)
  const [tone, text] = health(p)
  const off = !!busy || locked
  const after = env ? 'Summaries will then use the Claude key in .env and send incident data to Anthropic.' : 'The AI analyst will then be off.'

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
  const activate = (id: string | null) => run('active', () => api('/api/settings/llm/active', { method: 'PUT', body: JSON.stringify({ id }) }))

  return (
    <section className={`flex flex-col rounded-2 border bg-surface-1 p-4 ${p.is_active ? 'border-action' : 'border-line-1'}`}>
      <header className="flex items-start justify-between gap-2">
        <h3 className="flex min-w-0 items-center gap-2 font-semibold">
          {p.is_active && <Star className="size-4 shrink-0 fill-current text-action-text" aria-hidden />}
          <span className="break-words [overflow-wrap:anywhere]">{p.name}</span>
        </h3>
        <Badge tone={tone}>{text}</Badge>
      </header>
      <div className="mt-2 flex flex-wrap gap-2">
        {p.is_active && <Badge tone="action">Active</Badge>}
        <Badge plain>{PROVIDER[p.provider].label}</Badge>
        {p.effort && <Badge plain>Effort {p.effort}</Badge>}
      </div>
      <p className="mt-3 font-mono text-xs break-all text-signal">{p.model}</p>
      <p className="mt-2 flex items-start gap-1.5 text-xs text-ink-2">
        <Send className="mt-0.5 size-3.5 shrink-0" aria-hidden />
        <span>Sends incident data to <span className="font-mono break-all">{p.base_url}</span></span>
      </p>
      <p className="mt-1 flex items-center gap-1.5 text-xs text-ink-2">
        <KeyRound className="size-3.5 shrink-0" aria-hidden />
        {p.key_source === 'ares' ? `${p.key_last4 ? `…${p.key_last4} · ` : ''}stored encrypted` : p.key_source === 'unreadable' ? 'stored key cannot be decrypted, so enter it again' : 'no API key'}
      </p>
      {p.instructions && <p className="mt-1 line-clamp-2 text-xs text-ink-2" title={p.instructions}>Extra instructions: {p.instructions}</p>}
      {p.health && !tested && (
        <p className={`mt-1 text-xs ${p.health.status === 'error' ? 'text-state-fail' : 'text-ink-2'}`}>
          Last checked {when(p.health.at)}{p.health.error && `: ${p.health.error}`}
        </p>
      )}
      {p.updated_by_username && <p className="mt-1 text-xs text-ink-2">Changed by {p.updated_by_username}, {when(p.updated_at)}</p>}
      {tested && (
        <p role="status" className={`mt-2 text-xs ${tested.status === 'ok' ? 'text-state-ok' : 'text-state-fail'}`}>
          {tested.status === 'ok' ? `Test passed: ${tested.model} answered` : `Test failed: ${tested.error}`}
        </p>
      )}
      {error && <ErrorNote className="mt-2">{error}</ErrorNote>}
      <div className="mt-auto flex flex-wrap gap-2 pt-3">
        {p.is_active
          ? <Button disabled={off} onClick={() => window.confirm(`Stop using ${p.name}? ${after}`) && activate(null)}>Stop using</Button>
          : <Button disabled={off || blocked(p)} onClick={() => window.confirm(`Use ${p.name}? New summaries will send incident data to ${p.base_url}.`) && activate(p.id)}><Star aria-hidden /> Set active</Button>}
        <Button disabled={off || blocked(p)} title="Sends one fixed sentence, never incident data" onClick={() => run('test', async () => setTested(await api<Tested>(`/api/settings/llm/${p.id}/test`, { method: 'POST', body: '{}' })))}>
          <FlaskConical aria-hidden /> {busy === 'test' ? 'Testing…' : 'Test'}
        </Button>
        <Button disabled={off} onClick={onEdit}><Pencil aria-hidden /> Edit</Button>
        <Button
          variant="ghost" disabled={off} aria-label={`Delete ${p.name}`} title="Delete"
          onClick={() => window.confirm(`Delete ${p.name} and its stored key? This cannot be undone.${p.is_active ? ` ${after}` : ''}`) && run('delete', () => api(`/api/settings/llm/${p.id}`, { method: 'DELETE' }))}
        >
          <Trash2 aria-hidden />
        </Button>
      </div>
    </section>
  )
}

/** Admin-only model profiles for the AI analyst. */
export function LlmSettings({ onChanged }: { onChanged: () => void }) {
  const [data, setData] = useState<Data | null>(null)
  const [error, setError] = useState('')
  /** A profile ID, 'new', or null. One form at a time. */
  const [editing, setEditing] = useState<string | null>(null)
  const load = useCallback(() => {
    api<Data>('/api/settings/llm').then((d) => { setData(d); setError('') }).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  const changed = () => { load(); onChanged() }
  const done = (saved: boolean) => { setEditing(null); if (saved) changed() }
  const active = data?.items.some((p) => p.is_active)

  return (
    <Card
      title="Model profiles"
      action={data && <Button variant="primary" disabled={editing !== null} onClick={() => setEditing('new')}><Plus aria-hidden /> Add profile</Button>}
    >
      <p className="mb-3 text-xs text-ink-2">
        The active profile writes every new summary. If it fails, ARES reports the error and does not try another provider. Keys are encrypted and never shown again. Every change is audited.
      </p>
      {data && !data.encryption_ready && (
        <p className="mb-3 rounded-1 bg-sev-medium-tint px-3 py-2 text-xs text-sev-medium">
          ENCRYPTION_KEY is not set, so API keys cannot be stored here. Generate one with <code>openssl rand -base64 32</code>.
        </p>
      )}
      {data?.env && !active && (
        <p className="mb-3 text-xs text-ink-2">
          No profile is active, so summaries use the Claude key in .env{data.env.key_last4 && ` (…${data.env.key_last4})`} with <span className="font-mono text-signal">{data.env.model}</span>.
        </p>
      )}
      {error && <ErrorNote className="mb-3">{error}</ErrorNote>}
      {!data && !error && <Loading />}
      {editing === 'new' && data && <div className="mb-3"><ProfileForm p={null} encryptionReady={data.encryption_ready} onDone={done} /></div>}
      {data?.items.length === 0 && editing !== 'new' && <EmptyState title="No profiles yet" hint="Add Claude, an OpenAI-compatible provider, or a local model." />}
      <div className="grid gap-3 lg:grid-cols-2 xl:grid-cols-3">
        {data?.items.map((p) => editing === p.id
          ? <div key={p.id} className="lg:col-span-2 xl:col-span-3"><ProfileForm p={p} encryptionReady={data.encryption_ready} onDone={done} /></div>
          : <ProfileCard key={p.id} p={p} env={!!data.env} locked={editing !== null} onEdit={() => setEditing(p.id)} onChanged={changed} />)}
      </div>
    </Card>
  )
}
