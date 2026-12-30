import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import { Badge, Card, EmptyState, Loading, PageHeader, StatusDot, table } from '../ui'
import { INTEGRATION_LABEL, when, type Integration } from '../soc'
import { IntelSettings } from './IntelSettings'

const CTI = { does: 'Enriches public IPs on incidents and lookups (Phase 4).', setup: 'An admin adds the API key on the card above, or in .env.' }
// What each integration does in ARES today, and how to switch it on.
const ROLE: Record<string, { does: string; setup: string }> = {
  wazuh: { does: 'Pushes alerts into ARES as events (Phase 3).', setup: 'Set WAZUH_WEBHOOK_TOKEN, then follow docs/runbooks/wazuh.md' },
  virustotal: CTI,
  otx: CTI,
  abuseipdb: CTI,
  thehive: { does: 'Exports an incident as a TheHive case, from the incident page.', setup: 'Set THEHIVE_BASE_URL and THEHIVE_API_KEY in .env' },
  cortex: { does: "Runs the configured analyzer on an incident's IP, from the incident page.", setup: 'Set CORTEX_BASE_URL, CORTEX_API_KEY and CORTEX_ANALYZER_ID in .env' },
  shuffle: { does: 'Sends incident context to a Shuffle workflow webhook. It never runs containment.', setup: 'Set SHUFFLE_WEBHOOK_URL in .env' },
  anthropic: { does: 'Writes AI incident summaries on request (assistance, not evidence).', setup: 'Set ANTHROPIC_API_KEY in .env' },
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
      <PageHeader title="Integrations" subtitle="Connection settings, status and last delivery per integration" />
      {user?.role === 'admin' && <IntelSettings onChanged={load} />}
      <Card title="All integrations">
        {error && <p role="alert" className="text-danger">{error}</p>}
        {!list && !error && <Loading />}
        {list?.length === 0 && <EmptyState title="No integrations defined" />}
        {list && list.length > 0 && (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead>
                <tr>{['Integration', 'Status', 'Last event received', 'Notes'].map((h) => <th key={h} className={table.th}>{h}</th>)}</tr>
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
                      <td className={table.td}><Badge tone={on ? 'signal' : 'neutral'}>{i.status.replace('_', ' ')}</Badge></td>
                      <td className={`${table.td} whitespace-nowrap text-muted tabular-nums`}>
                        {i.last_event_at ? when(i.last_event_at) : !pushes ? 'n/a (ARES calls it)' : on ? 'Waiting for the first event' : '—'}
                      </td>
                      <td className={`${table.td} text-muted`}>
                        {role ? (on ? role.does : role.setup) : 'Planned for a later phase'}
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
