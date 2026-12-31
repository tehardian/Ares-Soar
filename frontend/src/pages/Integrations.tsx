import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import { tr, trState } from '../i18n'
import { useAuth } from '../auth'
import { Badge, Card, EmptyState, Heads, Loading, PageHeader, StatusDot, table, ErrorNote } from '../ui'
import { INTEGRATION_LABEL, when, type Integration } from '../soc'
import { AutoIncidents } from './AutoIncidents'
import { ConnectorSettings } from './ConnectorSettings'
import { IntelSettings } from './IntelSettings'
import { NotificationSettings } from './NotificationSettings'

const CTI = { does: tr('Enriches public IPs on incidents and lookups.'), setup: tr('An admin adds the API key on the card above, or in .env.') }
const NOTIFY = { does: tr('Sends short messages about approvals, incidents and failures.'), setup: tr('An admin adds a channel on the card above.') }
// What each integration does in ARES today, and how to switch it on.
const ROLE: Record<string, { does: string; setup: string }> = {
  wazuh: { does: tr('Pushes alerts into ARES as events.'), setup: tr('An admin creates a token on the card above, then follows docs/runbooks/wazuh.md') },
  virustotal: CTI,
  otx: CTI,
  abuseipdb: CTI,
  thehive: { does: tr('Exports an incident as a TheHive case, from the incident page.'), setup: tr('An admin sets it up on the card above, or in .env.') },
  cortex: { does: tr("Runs the configured analyzer on an incident's IP, from the incident page."), setup: tr('An admin sets it up on the card above, or in .env.') },
  shuffle: { does: tr('Sends incident context to a Shuffle workflow webhook. It never runs containment.'), setup: tr('An admin sets it up on the card above, or in .env.') },
  telegram: NOTIFY,
  slack: NOTIFY,
  jira: NOTIFY,
  anthropic: { does: tr('Writes AI incident summaries on request (assistance, not evidence).'), setup: tr('An admin adds a model profile on the AI Security Analyst page.') },
}

export function Integrations() {
  const { user } = useAuth()
  const [list, setList] = useState<Integration[] | null>(null)
  const [error, setError] = useState('')

  const load = useCallback(() => {
    api<Integration[]>('/api/integrations').then(setList).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])

  return (
    <div className="space-y-4">
      <PageHeader title={tr('Integrations')} subtitle={tr('Connection settings, status and last delivery per integration')} />
      {user?.role === 'admin' && <ConnectorSettings onChanged={load} />}
      <AutoIncidents />
      {user?.role === 'admin' && <NotificationSettings onChanged={load} />}
      {user?.role === 'admin' && <IntelSettings onChanged={load} />}
      <Card title={tr('All integrations')}>
        {error && <ErrorNote>{error}</ErrorNote>}
        {!list && !error && <Loading />}
        {list?.length === 0 && <EmptyState title={tr('No integrations defined')} />}
        {list && list.length > 0 && (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead>
                <tr><Heads cols={['Integration', 'Status', 'Last event received', 'Notes']} /></tr>
              </thead>
              <tbody>
                {list.map((i) => {
                  const role = ROLE[i.name]
                  const on = i.status === 'configured'
                  const pushes = i.name === 'wazuh' // the others are called by ARES and never send events
                  return (
                    <tr key={i.name} className={table.tr}>
                      <td className={`${table.td} font-medium`}>
                        <span className="flex items-center gap-2"><StatusDot ok={on && i.last_event_at ? true : null} />{INTEGRATION_LABEL[i.name] ?? i.name}</span>
                      </td>
                      <td className={table.td}><Badge tone={on ? 'signal' : 'neutral'}>{trState(i.status)}</Badge></td>
                      <td className={`${table.td} whitespace-nowrap text-ink-2 tabular-nums`}>
                        {i.last_event_at ? when(i.last_event_at) : !pushes ? tr('n/a (ARES calls it)') : on ? tr('Waiting for the first event') : '—'}
                      </td>
                      <td className={`${table.td} text-ink-2`}>
                        {role ? (on ? role.does : role.setup) : '—'}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}
