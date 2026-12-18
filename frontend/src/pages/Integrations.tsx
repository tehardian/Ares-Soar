import { useCallback, useEffect, useState } from 'react'
import { Plug } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../auth'
import { Badge, Card, EmptyState, PageHeader, StatusDot, table } from '../ui'
import { INTEGRATION_LABEL, when, type Integration } from '../soc'
import { IntelSettings } from './IntelSettings'

const CTI = { does: 'Enriches public IPs on incidents and lookups (Phase 4).', setup: 'An admin adds the API key on the card above, or in .env.' }
// What each integration does in ARES today, and how to switch it on.
const ROLE: Record<string, { does: string; setup: string }> = {
  wazuh: { does: 'Pushes alerts into ARES as events (Phase 3).', setup: 'Set WAZUH_WEBHOOK_TOKEN, then follow docs/runbooks/wazuh.md' },
  virustotal: CTI,
  otx: CTI,
  abuseipdb: CTI,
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
      <PageHeader title="Integrations" subtitle="Connection settings, status and last delivery per integration" icon={Plug} />
      {user?.role === 'admin' && <IntelSettings onChanged={load} />}
      <Card title="All integrations" icon={Plug}>
        {error && <p role="alert" className="text-danger">{error}</p>}
        {list?.length === 0 && <EmptyState icon={Plug} title="No integrations defined" />}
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
                  const cti = role === CTI
                  return (
                    <tr key={i.name} className={table.tr}>
                      <td className={`${table.td} font-medium`}>
                        <span className="flex items-center gap-2"><StatusDot ok={on ? (cti || i.last_event_at !== null) : null} />{INTEGRATION_LABEL[i.name] ?? i.name}</span>
                      </td>
                      <td className={table.td}><Badge tone={on ? 'cyan' : 'grey'}>{i.status.replace('_', ' ')}</Badge></td>
                      <td className={`${table.td} whitespace-nowrap text-muted tabular-nums`}>
                        {cti ? 'n/a (ARES calls it)' : i.last_event_at ? when(i.last_event_at) : on ? 'Waiting for the first event' : '—'}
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
