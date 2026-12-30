import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { FlaskConical, KeyRound, Pencil, Power } from 'lucide-react'
import { api } from '../api'
import { tr, trServer, type Key } from '../i18n'
import { Badge, Button, Card, Loading, field, type Tone, ErrorNote } from '../ui'
import { INTEGRATION_LABEL, when, type IntelResult } from '../soc'

type Setting = {
  name: string
  enabled: boolean
  key_source: 'ares' | 'env' | 'unreadable' | 'none'
  key_last4: string | null
  base_url: string
  base_url_overridden: boolean
  updated_by_username: string | null
  updated_at: string | null
  health: { status: 'ok' | 'error' | 'rate_limited'; at: string; error: string | null } | null
}

const SOURCE: Record<Setting['key_source'], string> = {
  ares: tr('key stored in ARES (encrypted)'),
  env: tr('key from .env'),
  unreadable: tr('stored key cannot be decrypted, so enter it again'),
  none: tr('no API key'),
}

const stale = (s: Setting) => !!(s.health && s.updated_at && new Date(s.health.at) < new Date(s.updated_at))

/** Health from the newest real lookup; never a guess. */
function health(s: Setting): [Tone, Key] {
  if (!s.enabled) return ['neutral', 'Disabled']
  if (s.key_source === 'none' || s.key_source === 'unreadable') return ['neutral', 'No key']
  if (!s.health) return ['neutral', 'Not used yet']
  // A lookup from before the last settings change says nothing about the current key.
  if (stale(s)) return ['neutral', 'Not checked since change']
  if (s.health.status === 'ok') return ['ok', 'Healthy']
  if (s.health.status === 'rate_limited') return ['warn', 'Rate limited']
  return ['fail', 'Error']
}

function ProviderCard({ s, encryptionReady, onChanged }: { s: Setting; encryptionReady: boolean; onChanged: () => void }) {
  const [editing, setEditing] = useState(false)
  const [key, setKey] = useState('')
  const savedUrl = s.base_url_overridden ? s.base_url : ''
  const [url, setUrl] = useState(savedUrl)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [tested, setTested] = useState<IntelResult | null>(null)
  const [tone, label] = health(s)
  // A key never follows an address change; the server refuses it too.
  const moved = url.trim() !== savedUrl

  async function run(fn: () => Promise<unknown>) {
    setBusy(true)
    setError('')
    try {
      await fn()
      onChanged()
      return true
    } catch (e) {
      setError((e as Error).message)
      return false
    } finally {
      setBusy(false)
    }
  }
  const put = (body: object) => api(`/api/settings/intel/${s.name}`, { method: 'PUT', body: JSON.stringify(body) })

  async function save(e: FormEvent) {
    e.preventDefault()
    const body: Record<string, unknown> = { base_url: url.trim() || null }
    if (key.trim()) body.api_key = key.trim()
    if (await run(() => put(body))) {
      setKey('')
      setEditing(false)
    }
  }

  return (
    <section className={`rounded-2 border bg-surface-1 p-4 ${s.enabled ? 'border-line-1' : 'border-line-1 opacity-80'}`}>
      <header className="flex items-start justify-between gap-2">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="font-semibold">{INTEGRATION_LABEL[s.name] ?? s.name}</h3>
            <Badge tone="action">CTI</Badge>
          </div>
          <p className="mt-0.5 font-mono text-xs text-ink-2">{s.base_url}{s.base_url_overridden && ` ${tr('(custom)')}`}</p>
        </div>
        <span className="shrink-0 whitespace-nowrap" title={s.health?.error ?? undefined}><Badge tone={tone}>{tr(label)}</Badge></span>
      </header>
      <p className="mt-2 flex items-center gap-1.5 text-xs text-ink-2">
        <KeyRound className="size-3.5" aria-hidden />
        {s.key_last4 ? `…${s.key_last4} · ` : ''}{SOURCE[s.key_source]}
      </p>
      {s.health && s.enabled && !stale(s) && (
        <p className={`mt-1 text-xs ${s.health.status === 'error' ? 'text-state-fail' : 'text-ink-2'}`}>
          {tr('Last lookup {at}', { at: when(s.health.at) })}{s.health.status === 'error' && `: ${trServer(s.health.error ?? '')}`}
        </p>
      )}
      {s.updated_by_username && <p className="mt-1 text-xs text-ink-2">{tr('Changed by {name}, {at}', { name: s.updated_by_username, at: s.updated_at ? when(s.updated_at) : '' })}</p>}

      {editing && (
        <form onSubmit={save} className="mt-3 space-y-2">
          <input
            className={field} type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)}
            placeholder={encryptionReady ? moved ? tr('Enter the API key again for the new address') : tr('New API key (leave empty to keep the current one)') : tr('Set ENCRYPTION_KEY in .env to store keys here')}
            required={moved} disabled={!encryptionReady} aria-label={`${s.name} API key`}
          />
          <input className={field} value={url} disabled={!encryptionReady} onChange={(e) => setUrl(e.target.value)} placeholder={tr('Base URL (empty = default or .env)')} aria-label={`${s.name} base URL`} />
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" type="submit" disabled={busy}>{tr('Save')}</Button>
            {s.key_source === 'ares' || s.key_source === 'unreadable' ? (
              <Button type="button" variant="ghost" disabled={busy} onClick={() => window.confirm(tr('Remove the stored {name} key and its custom address, if any? The key cannot be recovered; ARES falls back to .env.', { name: INTEGRATION_LABEL[s.name] ?? s.name })) && run(() => put({ clear_key: true })).then((ok) => { if (ok) setEditing(false) })}>{tr('Remove stored key')}</Button>
            ) : null}
            <Button type="button" variant="ghost" onClick={() => setEditing(false)}>{tr('Cancel')}</Button>
          </div>
        </form>
      )}

      {error && <ErrorNote className="mt-2">{error}</ErrorNote>}
      {tested && (
        <p className={`mt-2 text-xs ${tested.status === 'ok' ? 'text-state-ok' : 'text-state-fail'}`}>
          {tr('Test (8.8.8.8): {result}', { result: tested.status === 'ok' ? tr('connected, provider answered') : tested.status === 'rate_limited' ? tr('rate limited by the provider') : trServer(tested.error ?? '') })}
        </p>
      )}

      <div className="mt-3 flex gap-2">
        {!editing && <Button className="flex-1" disabled={busy} onClick={() => { setUrl(savedUrl); setKey(''); setEditing(true) }}><Pencil className="size-4" aria-hidden /> {tr('Edit')}</Button>}
        <Button
          disabled={busy || s.key_source === 'none' || s.key_source === 'unreadable'}
          onClick={() => run(async () => setTested(await api<IntelResult>(`/api/settings/intel/${s.name}/test`, { method: 'POST', body: '{}' })))}
        >
          <FlaskConical className="size-4" aria-hidden /> {tr('Test')}
        </Button>
        <Button
          disabled={busy} aria-pressed={s.enabled}
          onClick={() => run(() => put({ enabled: !s.enabled }))}
          title={s.enabled ? tr('Turn off: ARES stops calling this provider') : tr('Turn on')}
        >
          <Power className="size-4" aria-hidden /> {s.enabled ? tr('On') : tr('Off')}
        </Button>
      </div>
    </section>
  )
}

/** Admin-only card grid for the threat-intel providers. */
export function IntelSettings({ onChanged }: { onChanged: () => void }) {
  const [data, setData] = useState<{ encryption_ready: boolean; items: Setting[] } | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    api<{ encryption_ready: boolean; items: Setting[] }>('/api/settings/intel').then(setData).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  return (
    <Card title={tr('Threat intelligence providers')}>
      <p className="mb-3 text-xs text-ink-2">
        {tr('Keys saved here are encrypted and override .env. Keys are never shown again, only their last four characters. Every change is audited.')}
      </p>
      {data && !data.encryption_ready && (
        <p className="mb-3 rounded-1 bg-sev-medium-tint px-3 py-2 text-xs text-sev-medium">
          {tr('ENCRYPTION_KEY is not set, so keys can only come from .env. Generate one with')} <code>openssl rand -base64 32</code>.
        </p>
      )}
      {error && <ErrorNote>{error}</ErrorNote>}
      {!data && !error && <Loading />}
      <div className="grid gap-3 lg:grid-cols-2 xl:grid-cols-3">
        {data?.items.map((s) => (
          <ProviderCard key={s.name} s={s} encryptionReady={data.encryption_ready} onChanged={() => { load(); onChanged() }} />
        ))}
      </div>
    </Card>
  )
}
