import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { FlaskConical, KeyRound, Pencil, Plus, Send, Star, Trash2 } from 'lucide-react'
import { api } from '../api'
import { tr, trServer, type Key } from '../i18n'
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

type Choice = { id: string; label: string; api: Provider; url: string; group: 'Cloud' | 'Local' | 'Other'; model?: string }
/**
 * Providers offered in the form. `api` is the request format: everything but Claude speaks OpenAI's.
 * The backend stores only the format and the address, so adding a provider here is one line.
 */
const CHOICES: Choice[] = [
  { id: 'anthropic', label: 'Anthropic (Claude)', api: 'anthropic', url: 'https://api.anthropic.com', group: 'Cloud', model: 'claude-opus-5-6' },
  { id: 'openai', label: 'OpenAI', api: 'openai', url: 'https://api.openai.com/v1', group: 'Cloud' },
  { id: 'gemini', label: 'Google Gemini', api: 'openai', url: 'https://generativelanguage.googleapis.com/v1beta/openai', group: 'Cloud' },
  { id: 'deepseek', label: 'DeepSeek', api: 'openai', url: 'https://api.deepseek.com', group: 'Cloud' },
  { id: 'xai', label: 'xAI (Grok)', api: 'openai', url: 'https://api.x.ai/v1', group: 'Cloud' },
  { id: 'mistral', label: 'Mistral', api: 'openai', url: 'https://api.mistral.ai/v1', group: 'Cloud' },
  { id: 'qwen', label: tr('Alibaba Qwen (international)'), api: 'openai', url: 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1', group: 'Cloud' },
  { id: 'moonshot', label: 'Moonshot (Kimi)', api: 'openai', url: 'https://api.moonshot.ai/v1', group: 'Cloud' },
  { id: 'zai', label: 'Z.ai (GLM)', api: 'openai', url: 'https://api.z.ai/api/paas/v4', group: 'Cloud' },
  { id: 'minimax', label: 'MiniMax', api: 'openai', url: 'https://api.minimax.io/v1', group: 'Cloud' },
  { id: 'groq', label: 'Groq', api: 'openai', url: 'https://api.groq.com/openai/v1', group: 'Cloud' },
  { id: 'cerebras', label: 'Cerebras', api: 'openai', url: 'https://api.cerebras.ai/v1', group: 'Cloud' },
  { id: 'together', label: 'Together AI', api: 'openai', url: 'https://api.together.xyz/v1', group: 'Cloud' },
  { id: 'openrouter', label: 'OpenRouter', api: 'openai', url: 'https://openrouter.ai/api/v1', group: 'Cloud' },
  { id: 'ollama', label: 'Ollama', api: 'openai', url: 'http://127.0.0.1:11434/v1', group: 'Local' },
  { id: 'lmstudio', label: 'LM Studio', api: 'openai', url: 'http://127.0.0.1:1234/v1', group: 'Local' },
  { id: 'other-openai', label: tr('Other, OpenAI-compatible'), api: 'openai', url: '', group: 'Other' },
  { id: 'other-anthropic', label: tr('Other, Anthropic-compatible'), api: 'anthropic', url: '', group: 'Other' },
]
/** Named after the address, so the label always says where data really goes. */
const choiceOf = (p: Profile) =>
  CHOICES.find((c) => c.api === p.provider && c.url === p.base_url) ?? CHOICES.find((c) => c.api === p.provider && !c.url)!
const EFFORTS = ['low', 'medium', 'high', 'xhigh', 'max']

const blocked = (p: Profile) => p.key_source === 'unreadable' || (p.provider === 'anthropic' && p.key_source === 'none')

/** Health from the last real summary or test; never a guess. */
function health(p: Profile): [Tone, Key] {
  if (blocked(p)) return ['neutral', 'No key']
  if (!p.health) return ['neutral', 'Not checked yet']
  return p.health.status === 'ok' ? ['ok', 'Healthy'] : ['fail', 'Error']
}

function ProfileForm({ p, encryptionReady, onDone }: { p: Profile | null; encryptionReady: boolean; onDone: (saved: boolean) => void }) {
  const [f, setF] = useState({
    name: p?.name ?? '',
    model: p?.model ?? CHOICES[0].model!,
    base_url: p?.base_url ?? CHOICES[0].url,
    effort: p?.effort ?? '',
    instructions: p?.instructions ?? '',
    api_key: '',
    clear_key: false,
  })
  const [choice, setChoice] = useState(p ? choiceOf(p) : CHOICES[0])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const set = (patch: Partial<typeof f>) => setF((old) => ({ ...old, ...patch }))
  const hasKey = !!p && p.key_source !== 'none'

  async function save(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api(p ? `/api/settings/llm/${p.id}` : '/api/settings/llm', { method: p ? 'PUT' : 'POST', body: JSON.stringify({ ...f, provider: choice.api }) })
      onDone(true)
    } catch (err) {
      setError((err as Error).message)
      setBusy(false)
    }
  }

  return (
    <form onSubmit={save} className="space-y-3 rounded-2 border border-line-2 bg-surface-1 p-4" aria-label={p ? tr('Edit {name}', { name: p.name }) : tr('New profile')}>
      <h3 className="font-semibold">{p ? tr('Edit {name}', { name: p.name }) : tr('New profile')}</h3>
      <div className="grid gap-3 sm:grid-cols-2">
        <label>
          <span className={label}>{tr('Name')}</span>
          <input className={field} required maxLength={60} autoFocus value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder={tr('e.g. Claude main')} />
        </label>
        <label>
          <span className={label}>{tr('Provider')}</span>
          <select
            className={field} value={choice.id}
            onChange={(e) => {
              const next = CHOICES.find((c) => c.id === e.target.value)!
              setChoice(next)
              // A model ID belongs to its provider, so it does not carry over.
              set({ model: next.model ?? '', base_url: next.url })
            }}
          >
            {(['Cloud', 'Local', 'Other'] as const).map((g) => (
              <optgroup key={g} label={tr(g)}>
                {CHOICES.filter((c) => c.group === g).map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
              </optgroup>
            ))}
          </select>
        </label>
        <label>
          <span className={label}>{tr('Model')}</span>
          <input className={`${field} font-mono text-xs`} required maxLength={200} value={f.model} onChange={(e) => set({ model: e.target.value })} placeholder={tr('Model ID from the provider')} />
        </label>
        <label>
          <span className={label}>{tr('Effort')}</span>
          <select className={field} value={f.effort} onChange={(e) => set({ effort: e.target.value })}>
            <option value="">{tr('Model default')}</option>
            {EFFORTS.map((x) => <option key={x} value={x}>{trServer(x)}</option>)}
          </select>
        </label>
        <label className="sm:col-span-2">
          <span className={label}>{tr('Base URL')}</span>
          <input className={`${field} font-mono text-xs`} required type="url" maxLength={200} value={f.base_url} onChange={(e) => set({ base_url: e.target.value })} placeholder="https://…" />
          <span className="mt-1 block text-xs text-ink-2">
            {tr('Incident data is sent to this address.')}
            {choice.group === 'Local' && ` ${tr('127.0.0.1 is the machine or WSL distribution that runs the ARES backend.')}`}
          </span>
        </label>
        <label className="sm:col-span-2">
          <span className={label}>{tr('API key')}{choice.group !== 'Cloud' && ` ${tr('(optional)')}`}</span>
          <input
            className={field} type="password" autoComplete="off" required={choice.group === 'Cloud' && !hasKey} value={f.api_key} disabled={!encryptionReady || f.clear_key}
            onChange={(e) => set({ api_key: e.target.value })}
            placeholder={!encryptionReady ? tr('Set ENCRYPTION_KEY in .env to store keys') : hasKey ? tr('Leave empty to keep the current key') : ''}
          />
        </label>
        {hasKey && (
          <label className="flex items-center gap-2 text-xs text-ink-2 sm:col-span-2">
            <input type="checkbox" checked={f.clear_key} onChange={(e) => set({ clear_key: e.target.checked, api_key: '' })} />
            {tr('Remove the stored key when saving')}
          </label>
        )}
        <label className="sm:col-span-2">
          <span className={label}>{tr('Extra instructions')}</span>
          <textarea className={field} rows={3} maxLength={2000} value={f.instructions} onChange={(e) => set({ instructions: e.target.value })} placeholder={tr('e.g. Keep it under 200 words.')} />
          <span className="mt-1 block text-xs text-ink-2">{tr("Added after ARES's built-in safety instructions, which cannot be changed.")}</span>
        </label>
      </div>
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="flex gap-2">
        <Button variant="primary" type="submit" disabled={busy}>{tr('Save profile')}</Button>
        <Button type="button" variant="ghost" onClick={() => onDone(false)}>{tr('Cancel')}</Button>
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
  const after = env ? tr('Summaries will then use the Claude key in .env and send incident data to Anthropic.') : tr('The AI analyst will then be off.')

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
        <Badge tone={tone}>{tr(text)}</Badge>
      </header>
      <div className="mt-2 flex flex-wrap gap-2">
        {p.is_active && <Badge tone="action">{tr('Active')}</Badge>}
        <Badge plain>{choiceOf(p).label}</Badge>
        {p.effort && <Badge plain>{tr('Effort {level}', { level: trServer(p.effort) })}</Badge>}
      </div>
      <p className="mt-3 font-mono text-xs break-all text-signal">{p.model}</p>
      <p className="mt-2 flex items-start gap-1.5 text-xs text-ink-2">
        <Send className="mt-0.5 size-3.5 shrink-0" aria-hidden />
        <span>{tr('Sends incident data to')} <span className="font-mono break-all">{p.base_url}</span></span>
      </p>
      <p className="mt-1 flex items-center gap-1.5 text-xs text-ink-2">
        <KeyRound className="size-3.5 shrink-0" aria-hidden />
        {p.key_source === 'ares' ? `${p.key_last4 ? `…${p.key_last4} · ` : ''}${tr('stored encrypted')}` : p.key_source === 'unreadable' ? tr('stored key cannot be decrypted, so enter it again') : tr('no API key')}
      </p>
      {p.instructions && <p className="mt-1 line-clamp-2 text-xs text-ink-2" title={p.instructions}>{tr('Extra instructions')}: {p.instructions}</p>}
      {p.health && !tested && (
        <p className={`mt-1 text-xs ${p.health.status === 'error' ? 'text-state-fail' : 'text-ink-2'}`}>
          {tr('Last checked {at}', { at: when(p.health.at) })}{p.health.error && `: ${trServer(p.health.error)}`}
        </p>
      )}
      {p.updated_by_username && <p className="mt-1 text-xs text-ink-2">{tr('Changed by {name}, {at}', { name: p.updated_by_username, at: when(p.updated_at) })}</p>}
      {tested && (
        <p role="status" className={`mt-2 text-xs ${tested.status === 'ok' ? 'text-state-ok' : 'text-state-fail'}`}>
          {tested.status === 'ok' ? tr('Test passed: {model} answered', { model: tested.model ?? p.model }) : tr('Test failed: {why}', { why: trServer(tested.error ?? '') })}
        </p>
      )}
      {error && <ErrorNote className="mt-2">{error}</ErrorNote>}
      <div className="mt-auto flex flex-wrap gap-2 pt-3">
        {p.is_active
          ? <Button disabled={off} onClick={() => window.confirm(`${tr('Stop using {name}?', { name: p.name })} ${after}`) && activate(null)}>{tr('Stop using')}</Button>
          : <Button disabled={off || blocked(p)} onClick={() => window.confirm(tr('Use {name}? New summaries will send incident data to {url}.', { name: p.name, url: p.base_url })) && activate(p.id)}><Star aria-hidden /> {tr('Set active')}</Button>}
        <Button disabled={off || blocked(p)} title={tr('Sends one fixed sentence, never incident data')} onClick={() => run('test', async () => setTested(await api<Tested>(`/api/settings/llm/${p.id}/test`, { method: 'POST', body: '{}' })))}>
          <FlaskConical aria-hidden /> {busy === 'test' ? tr('Testing…') : tr('Test')}
        </Button>
        <Button disabled={off} onClick={onEdit}><Pencil aria-hidden /> {tr('Edit')}</Button>
        <Button
          variant="ghost" disabled={off} aria-label={tr('Delete {name}', { name: p.name })} title={tr('Delete')}
          onClick={() => window.confirm(`${tr('Delete {name} and its stored key? This cannot be undone.', { name: p.name })}${p.is_active ? ` ${after}` : ''}`) && run('delete', () => api(`/api/settings/llm/${p.id}`, { method: 'DELETE' }))}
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
      title={tr('Model profiles')}
      action={data && <Button variant="primary" disabled={editing !== null} onClick={() => setEditing('new')}><Plus aria-hidden /> {tr('Add profile')}</Button>}
    >
      <p className="mb-3 text-xs text-ink-2">
        {tr('The active profile writes every new summary. If it fails, ARES reports the error and does not try another provider. Keys are encrypted and never shown again. Every change is audited.')}
      </p>
      {data && !data.encryption_ready && (
        <p className="mb-3 rounded-1 bg-sev-medium-tint px-3 py-2 text-xs text-sev-medium">
          {tr('ENCRYPTION_KEY is not set, so API keys cannot be stored here. Generate one with')} <code>openssl rand -base64 32</code>.
        </p>
      )}
      {data?.env && !active && (
        <p className="mb-3 text-xs text-ink-2">
          {tr('No profile is active, so summaries use the Claude key in .env ({key}) with', { key: `…${data.env.key_last4 ?? ''}` })} <span className="font-mono text-signal">{data.env.model}</span>.
        </p>
      )}
      {error && <ErrorNote className="mb-3">{error}</ErrorNote>}
      {!data && !error && <Loading />}
      {editing === 'new' && data && <div className="mb-3"><ProfileForm p={null} encryptionReady={data.encryption_ready} onDone={done} /></div>}
      {data?.items.length === 0 && editing !== 'new' && <EmptyState title={tr('No profiles yet')} hint={tr('Add a cloud provider such as Claude, Gemini or DeepSeek, or a local model.')} />}
      <div className="grid gap-3 lg:grid-cols-2 xl:grid-cols-3">
        {data?.items.map((p) => editing === p.id
          ? <div key={p.id} className="lg:col-span-2 xl:col-span-3"><ProfileForm p={p} encryptionReady={data.encryption_ready} onDone={done} /></div>
          : <ProfileCard key={p.id} p={p} env={!!data.env} locked={editing !== null} onEdit={() => setEditing(p.id)} onChanged={changed} />)}
      </div>
    </Card>
  )
}
