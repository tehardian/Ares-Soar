import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { api } from '../api'
import { Link } from 'react-router-dom'
import { lang, tr, trServer } from '../i18n'
import { useAuth } from '../auth'
import { Badge, Button, Card, DryRun, ErrorNote, Loading, field, label } from '../ui'
import { Destinations, StepList, usePlaybooks } from './Playbooks'
import { SEVERITIES, qs, when, type Severity } from '../soc'

type Settings = { enabled: boolean; min_severity: Severity; window_minutes: number; max_per_hour: number; playbook_id: string | null; max_runs_per_day: number; lang: string }
export type AutoIncidentState = { settings: Settings; updated_by_username: string | null; updated_at: string | null; limited_last_hour: number; runs_limited_last_day: number }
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
  const [done, setDone] = useState(false)
  const { data: playbooks } = usePlaybooks()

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
    setDone(false)
    setError('')
    try {
      take(await api<AutoIncidentState>(URL, { method: 'PUT', body: JSON.stringify({ ...next, lang }) }))
      setDone(true)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const chosen = playbooks?.items.find((p) => p.id === s?.playbook_id)
  const on = saved?.settings.enabled ?? false
  const changed = !!s && !!saved && (Object.keys(s) as (keyof Settings)[]).some((k) => s[k] !== saved.settings[k])
  const num = (k: 'window_minutes' | 'max_per_hour' | 'max_runs_per_day', min: number, max: number, name: string) => s && (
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
        {tr('ARES turns serious Wazuh alerts into incidents and adds repeated alerts to the same one.')}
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
          <div className="mt-4 space-y-3 border-t border-line-1 pt-3">
            <div className="grid gap-3 sm:grid-cols-3">
              <label className="sm:col-span-2">
                <span className={label}>{tr('Playbook ARES starts on each new automatic incident')}</span>
                <select className={field} disabled={!admin || busy || !playbooks} value={s.playbook_id ?? ''} onChange={(e) => setS({ ...s, playbook_id: e.target.value || null })}>
                  <option value="">{tr('None: people start playbooks')}</option>
                  {playbooks?.items.filter((p) => p.enabled || p.id === s.playbook_id).map((p) => <option key={p.id} value={p.id}>{p.name}{p.enabled ? '' : ` (${tr('disabled')})`}</option>)}
                  {s.playbook_id && playbooks && !chosen && <option value={s.playbook_id}>{tr('Archived playbook')}</option>}
                </select>
              </label>
              {s.playbook_id && num('max_runs_per_day', 1, 200, tr('Most automatic runs per day'))}
            </div>
            {chosen && playbooks && (
              <>
                <StepList steps={chosen.steps} />
                <p className="text-xs text-sev-medium">{tr('It starts one minute after the incident opens, without anyone clicking:')}</p>
                <Destinations steps={chosen.steps} services={playbooks.services} />
                {chosen.steps.some((x) => x.type === 'block_ip' && x.target === 'chosen') && <p className="text-xs text-ink-2">{tr('The IP to block is the source address of the alert that opened the incident.')}</p>}
                {chosen.steps.some((x) => x.type === 'block_ip') && (
                  <DryRun>{tr('A block is only requested, never carried out without an admin. ARES is the requester, so any admin may approve it, including the one who chose this playbook.')} <Link to="/response" className="text-action-text hover:underline">{tr('Response Center')}</Link></DryRun>
                )}
              </>
            )}
            {saved.runs_limited_last_day > 0 && <p role="status" className="text-xs text-sev-medium">{tr('Daily limit reached: {n} incidents of the last 24 hours got no automatic playbook.', { n: saved.runs_limited_last_day })}</p>}
          </div>
          {admin && (
            <div className="mt-3 flex flex-wrap items-center gap-2">
              {on && <Button variant="primary" type="submit" disabled={busy || !changed}>{tr('Save')}</Button>}
              {on
                ? <Button type="button" disabled={busy} onClick={() => save({ ...saved.settings, enabled: false })}>{tr('Turn off')}</Button>
                : <Button variant="primary" type="submit" disabled={busy}>{tr('Save and turn on')}</Button>}
              <span role="status" className={`text-xs ${changed ? 'font-medium text-sev-medium' : 'text-state-ok'}`}>
                {changed ? tr('Not saved yet: your changes apply only after saving.') : done && tr('Saved.')}
              </span>
            </div>
          )}
        </form>
      )}
      {error && <ErrorNote className="mt-3">{trServer(error)}</ErrorNote>}
    </Card>
  )
}
