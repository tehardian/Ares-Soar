import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { api } from '../api'
import { tr, trServer } from '../i18n'
import { useAuth } from '../auth'
import { Badge, Button, Card, ErrorNote, Loading, field, label } from '../ui'
import { SEVERITIES, qs, when, type Severity } from '../soc'

type Settings = { enabled: boolean; min_severity: Severity; window_minutes: number; max_per_hour: number }
export type AutoIncidentState = { settings: Settings; updated_by_username: string | null; updated_at: string | null; limited_last_hour: number }
type Preview = { alerts: number; incidents: number; limited: number }

const URL = '/api/settings/auto-incidents'

/** Everyone sees the settings; only admins change them. */
export function AutoIncidents() {
  const { user } = useAuth()
  const admin = user?.role === 'admin'
  const [saved, setSaved] = useState<AutoIncidentState | null>(null)
  const [s, setS] = useState<Settings | null>(null)
  const [preview, setPreview] = useState<Preview | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const take = useCallback((d: AutoIncidentState) => { setSaved(d); setS(d.settings) }, [])
  useEffect(() => { api<AutoIncidentState>(URL).then(take).catch((e) => setError(e.message)) }, [take])

  const query = s && qs({ min_severity: s.min_severity, window_minutes: String(s.window_minutes), max_per_hour: String(s.max_per_hour) })
  useEffect(() => {
    if (!query) return
    let current = true
    setPreview(null)
    // Waits for typing to stop. A value the server refuses is explained on save.
    const t = setTimeout(() => api<Preview>(`${URL}/preview${query}`).then((p) => { if (current) setPreview(p) }).catch(() => {}), 400)
    return () => { current = false; clearTimeout(t) }
  }, [query])

  async function save(next: Settings) {
    setBusy(true)
    setError('')
    try {
      take(await api<AutoIncidentState>(URL, { method: 'PUT', body: JSON.stringify(next) }))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const on = saved?.settings.enabled ?? false
  const changed = !!s && !!saved && (Object.keys(s) as (keyof Settings)[]).some((k) => s[k] !== saved.settings[k])
  const num = (k: 'window_minutes' | 'max_per_hour', min: number, max: number, name: string) => s && (
    <label>
      <span className={label}>{name}</span>
      <input
        type="number" className={field} min={min} max={max} required disabled={!admin || busy}
        value={s[k] || ''} onChange={(e) => setS({ ...s, [k]: Math.trunc(Number(e.target.value)) })}
      />
    </label>
  )

  return (
    <Card title={tr('Automatic incidents')} action={saved && <Badge tone={on ? 'action' : 'neutral'}>{on ? tr('On') : tr('Off')}</Badge>}>
      <p className="mb-3 text-xs text-ink-2">
        {tr('ARES turns serious Wazuh alerts into incidents and adds repeated alerts to the same one. It never blocks anything, starts a playbook or calls the AI.')}
      </p>
      {!s && !error && <Loading />}
      {s && saved && (
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); save({ ...s, enabled: true }) }}>
          <div className="grid gap-3 sm:grid-cols-3">
            <label>
              <span className={label}>{tr('Minimum severity')}</span>
              <select className={field} disabled={!admin || busy} value={s.min_severity} onChange={(e) => setS({ ...s, min_severity: e.target.value as Severity })}>
                {SEVERITIES.map((v) => <option key={v} value={v}>{trServer(v)}</option>)}
              </select>
            </label>
            {num('window_minutes', 5, 1440, tr('Group alerts within (minutes)'))}
            {num('max_per_hour', 1, 200, tr('Most new incidents per hour'))}
          </div>
          <p className="mt-3 text-xs text-ink-2" role="status">
            {!preview ? tr('Calculating the last 24 hours…')
              : preview.alerts === 0 ? tr('Last 24 hours: no Wazuh alert reached this severity.')
                : tr('With these settings, the last 24 hours would have given: {alerts} alerts → {incidents} incidents.', { alerts: preview.alerts, incidents: preview.incidents })}
            {!!preview?.limited && ` ${tr('{n} alerts over the hourly limit.', { n: preview.limited })}`}
          </p>
          <p className="mt-1 text-xs text-ink-2">
            {tr('Only alerts that arrive after switching on are used.')}
            {saved.updated_by_username && saved.updated_at && ` ${tr('Changed by {name}, {at}', { name: saved.updated_by_username, at: when(saved.updated_at) })}`}
          </p>
          {admin && (
            <div className="mt-3 flex flex-wrap gap-2">
              {on && <Button variant="primary" type="submit" disabled={busy || !changed}>{tr('Save')}</Button>}
              {on
                ? <Button type="button" disabled={busy} onClick={() => save({ ...saved.settings, enabled: false })}>{tr('Turn off')}</Button>
                : <Button variant="primary" type="submit" disabled={busy}>{tr('Save and turn on')}</Button>}
            </div>
          )}
        </form>
      )}
      {error && <ErrorNote className="mt-3">{trServer(error)}</ErrorNote>}
    </Card>
  )
}
