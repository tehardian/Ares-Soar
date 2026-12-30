import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Copy, FlaskConical, KeyRound, Pencil, Power } from 'lucide-react'
import { api } from '../api'
import { tr, trServer, type Key } from '../i18n'
import { Badge, Button, Card, ErrorNote, Loading, field, label, type Tone } from '../ui'
import { INTEGRATION_LABEL, when } from '../soc'

type Name = 'wazuh' | 'thehive' | 'cortex' | 'shuffle'
type Setting = {
  name: Name
  enabled: boolean
  key_source: 'ares' | 'env' | 'unreadable' | 'none'
  key_last4: string | null
  base_url: string | null
  analyzer_id: string | null
  health: { status: 'ok' | 'error'; at: string; error: string | null } | null
  updated_by_username: string | null
  updated_at: string | null
}
type Tested = { status: 'ok' | 'error'; error: string | null }

const DOES: Record<Name, Key> = {
  wazuh: 'Pushes alerts into ARES as events.',
  thehive: 'Exports an incident as a TheHive case, from the incident page.',
  cortex: "Runs the configured analyzer on an incident's IP, from the incident page.",
  shuffle: 'Sends incident context to a Shuffle workflow webhook. It never runs containment.',
}
const SOURCE: Record<Setting['key_source'], Key> = {
  ares: 'stored in ARES',
  env: 'from .env',
  unreadable: 'stored key cannot be decrypted, so enter it again',
  none: 'not set',
}

const ready = (s: Setting) => s.key_source === 'ares' || s.key_source === 'env'

/** Health from the last real call or test; never a guess. */
function health(s: Setting): [Tone, Key] {
  if (!s.enabled) return ['neutral', 'Disabled']
  if (!ready(s)) return ['neutral', 'Not configured']
  if (s.name === 'wazuh') return ['signal', 'Configured']
  if (!s.health) return ['neutral', 'Not checked yet']
  return s.health.status === 'ok' ? ['ok', 'Healthy'] : ['fail', 'Error']
}

/** The block for Wazuh's ossec.conf. The address is where the lab backend listens. */
const ossec = (token: string) => `<integration>
  <name>custom-ares</name>
  <hook_url>http://127.0.0.1:18080/api/integrations/wazuh/alerts</hook_url>
  <api_key>${token}</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>`

/** Shown once, right after the token is made: ARES keeps only its hash. */
function NewToken({ token, onDone }: { token: string; onDone: () => void }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="mt-3 rounded-1 border border-line-2 p-3" role="status">
      <p className="text-xs text-sev-medium">{tr('Copy this now: the token is not shown again.')}</p>
      <pre className="mt-2 max-w-full overflow-x-auto rounded-1 bg-surface-0 p-2 font-mono text-xs select-all">{ossec(token)}</pre>
      <p className="mt-2 text-xs text-ink-2">
        {tr('Paste it inside <ossec_config> on the Wazuh manager and restart Wazuh. The forwarder script is installed by hand: docs/runbooks/wazuh.md.')}
      </p>
      <div className="mt-2 flex gap-2">
        {/* The browser only offers the clipboard on localhost and HTTPS; elsewhere the text is selected by a click. */}
        {navigator.clipboard && (
          <Button onClick={() => navigator.clipboard.writeText(ossec(token)).then(() => setCopied(true), () => setCopied(false))}>
            <Copy aria-hidden /> {copied ? tr('Copied') : tr('Copy')}
          </Button>
        )}
        <Button variant="ghost" onClick={onDone}>{tr('Done')}</Button>
      </div>
    </div>
  )
}

function ConnectorForm({ s, encryptionReady, onDone }: { s: Setting; encryptionReady: boolean; onDone: (saved: boolean) => void }) {
  // A key from .env cannot be kept: saving here replaces the whole .env entry, so the key is required then.
  const stored = s.key_source === 'ares'
  const [url, setUrl] = useState(s.base_url ?? '')
  const [analyzer, setAnalyzer] = useState(s.analyzer_id ?? '')
  const [secret, setSecret] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const hook = s.name === 'shuffle'

  async function save(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      const body = { secret: secret.trim() || undefined, ...(hook ? {} : { base_url: url }), ...(s.name === 'cortex' ? { analyzer_id: analyzer } : {}) }
      await api(`/api/settings/connectors/${s.name}`, { method: 'PUT', body: JSON.stringify(body) })
      onDone(true)
    } catch (err) {
      setError((err as Error).message)
      setBusy(false)
    }
  }

  return (
    <form onSubmit={save} className="mt-3 space-y-2">
      {!hook && (
        <label className="block">
          <span className={label}>{tr('Base URL')}</span>
          <input className={`${field} font-mono text-xs`} type="url" required maxLength={200} value={url} onChange={(e) => setUrl(e.target.value)} placeholder={s.name === 'thehive' ? 'http://127.0.0.1:9000' : 'http://127.0.0.1:9001'} />
        </label>
      )}
      <label className="block">
        <span className={label}>{hook ? tr('Webhook URL') : tr('API key')}</span>
        <input
          className={field} type="password" autoComplete="off" required={!stored} maxLength={512} disabled={!encryptionReady} value={secret} onChange={(e) => setSecret(e.target.value)}
          placeholder={!encryptionReady ? tr('Set ENCRYPTION_KEY in .env to store keys') : stored ? tr('Leave empty to keep the current key') : ''}
        />
        {hook && <span className="mt-1 block text-xs text-ink-2">{tr('Anyone with this URL can start the workflow, so it is stored like a key.')}</span>}
      </label>
      {s.name === 'cortex' && (
        <label className="block">
          <span className={label}>{tr('Analyzer ID')}</span>
          <input className={`${field} font-mono text-xs`} required maxLength={128} value={analyzer} onChange={(e) => setAnalyzer(e.target.value)} />
        </label>
      )}
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="flex gap-2">
        <Button variant="primary" type="submit" disabled={busy || !encryptionReady}>{tr('Save')}</Button>
        <Button type="button" variant="ghost" onClick={() => onDone(false)}>{tr('Cancel')}</Button>
      </div>
    </form>
  )
}

function ConnectorCard({ s, encryptionReady, onChanged }: { s: Setting; encryptionReady: boolean; onChanged: () => void }) {
  const [editing, setEditing] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [tested, setTested] = useState<Tested | null>(null)
  const [token, setToken] = useState('')
  const [tone, text] = health(s)
  const wazuh = s.name === 'wazuh'
  const title = INTEGRATION_LABEL[s.name]

  async function run(fn: () => Promise<unknown>) {
    setBusy(true)
    setError('')
    setTested(null)
    try {
      await fn()
      onChanged()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const put = (body: object) => api(`/api/settings/connectors/${s.name}`, { method: 'PUT', body: JSON.stringify(body) })
  const post = <T,>(what: string) => api<T>(`/api/settings/connectors/${s.name}/${what}`, { method: 'POST', body: '{}' })

  function makeToken() {
    if (ready(s) && !window.confirm(tr('Make a new Wazuh token? The current one stops working at once, until you put the new one in ossec.conf.'))) return
    run(async () => setToken((await post<{ token: string }>('token')).token))
  }
  function test() {
    // Shuffle has nothing to read, so testing it really starts the workflow.
    if (s.name === 'shuffle' && !window.confirm(tr('This starts the Shuffle workflow once, with a message marked as a test and no incident data. Continue?'))) return
    run(async () => setTested(await post<Tested>('test')))
  }
  function clear() {
    if (!window.confirm(tr('Remove the settings stored for {name}? They cannot be recovered; ARES falls back to .env, if it is set there.', { name: title }))) return
    run(async () => { await put({ clear: true }); setToken('') })
  }

  return (
    <section className={`flex flex-col rounded-2 border border-line-1 bg-surface-1 p-4 ${s.enabled ? '' : 'opacity-80'}`}>
      <header className="flex items-start justify-between gap-2">
        <h3 className="font-semibold">{title}</h3>
        <Badge tone={tone}>{tr(text)}</Badge>
      </header>
      <p className="mt-1 text-xs text-ink-2">{tr(DOES[s.name])}</p>
      {s.base_url && <p className="mt-2 font-mono text-xs break-all text-ink-2">{s.base_url}{s.name === 'shuffle' && '/…'}</p>}
      {s.analyzer_id && <p className="mt-1 text-xs text-ink-2">{tr('Analyzer ID')}: <span className="font-mono break-all">{s.analyzer_id}</span></p>}
      <p className="mt-2 flex items-center gap-1.5 text-xs text-ink-2">
        <KeyRound className="size-3.5 shrink-0" aria-hidden />
        {wazuh ? tr('Token') : s.name === 'shuffle' ? tr('Webhook URL') : tr('API key')}: {s.key_last4 && `…${s.key_last4} · `}{tr(SOURCE[s.key_source])}
      </p>
      {s.health && s.enabled && !tested && (
        <p className={`mt-1 text-xs ${s.health.status === 'error' ? 'text-state-fail' : 'text-ink-2'}`}>
          {tr('Last checked {at}', { at: when(s.health.at) })}{s.health.error && `: ${trServer(s.health.error)}`}
        </p>
      )}
      {s.updated_by_username && s.updated_at && <p className="mt-1 text-xs text-ink-2">{tr('Changed by {name}, {at}', { name: s.updated_by_username, at: when(s.updated_at) })}</p>}
      {tested && (
        <p role="status" className={`mt-2 text-xs ${tested.status === 'ok' ? 'text-state-ok' : 'text-state-fail'}`}>
          {tested.status === 'ok' ? tr('Test passed') : tr('Test failed: {why}', { why: trServer(tested.error ?? '') })}
        </p>
      )}
      {error && <ErrorNote className="mt-2">{error}</ErrorNote>}
      {token && <NewToken token={token} onDone={() => setToken('')} />}
      {editing ? (
        <ConnectorForm s={s} encryptionReady={encryptionReady} onDone={(saved) => { setEditing(false); if (saved) { setTested(null); onChanged() } }} />
      ) : (
        <div className="mt-auto flex flex-wrap gap-2 pt-3">
          {wazuh ? (
            <Button disabled={busy} onClick={makeToken}><KeyRound aria-hidden /> {ready(s) ? tr('New token') : tr('Create token')}</Button>
          ) : (
            <>
              <Button disabled={busy} onClick={() => setEditing(true)}><Pencil aria-hidden /> {ready(s) ? tr('Edit') : tr('Set up')}</Button>
              <Button disabled={busy || !s.enabled || !ready(s)} onClick={test}><FlaskConical aria-hidden /> {tr('Test')}</Button>
            </>
          )}
          <Button disabled={busy} aria-pressed={s.enabled} onClick={() => run(() => put({ enabled: !s.enabled }))} title={s.enabled ? tr('Turn off') : tr('Turn on')}>
            <Power aria-hidden /> {s.enabled ? tr('On') : tr('Off')}
          </Button>
          {(s.key_source === 'ares' || s.key_source === 'unreadable') && <Button variant="ghost" disabled={busy} onClick={clear}>{tr('Remove')}</Button>}
        </div>
      )}
    </section>
  )
}

/** Admin-only cards for Wazuh, TheHive, Cortex and Shuffle. */
export function ConnectorSettings({ onChanged }: { onChanged: () => void }) {
  const [data, setData] = useState<{ encryption_ready: boolean; items: Setting[] } | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    api<{ encryption_ready: boolean; items: Setting[] }>('/api/settings/connectors').then((d) => { setData(d); setError('') }).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  return (
    <Card title={tr('Security tools')}>
      <p className="mb-3 text-xs text-ink-2">
        {tr('Settings saved here replace the whole .env entry of that tool and apply at once. Keys are encrypted and never shown again. Every change is audited.')}
      </p>
      {data && !data.encryption_ready && (
        <p className="mb-3 rounded-1 bg-sev-medium-tint px-3 py-2 text-xs text-sev-medium">
          {tr('ENCRYPTION_KEY is not set, so keys can only come from .env. Generate one with')} <code>openssl rand -base64 32</code>.
        </p>
      )}
      {error && <ErrorNote>{error}</ErrorNote>}
      {!data && !error && <Loading />}
      <div className="grid gap-3 lg:grid-cols-2">
        {data?.items.map((s) => (
          <ConnectorCard key={s.name} s={s} encryptionReady={data.encryption_ready} onChanged={() => { load(); onChanged() }} />
        ))}
      </div>
    </Card>
  )
}
