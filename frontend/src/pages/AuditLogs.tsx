import { useCallback, useEffect, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { api } from '../api'
import { tr, trServer } from '../i18n'
import { Badge, Button, Card, EmptyState, Heads, Loading, PageHeader, table, ErrorNote } from '../ui'
import { when } from '../soc'

type Row = {
  id: number
  at: string
  actor_username: string
  action: string
  target_type: string | null
  target_id: string | null
  outcome: 'success' | 'failure' | 'denied'
  source_ip: string | null
  details: Record<string, unknown>
}
type Page = { items: Row[]; next_before_id: number | null }

const OUTCOME = { success: 'ok', failure: 'fail', denied: 'warn' } as const

export function AuditLogs() {
  const [rows, setRows] = useState<Row[]>([])
  const [next, setNext] = useState<number | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState('')

  const load = useCallback(async (before: number | null) => {
    try {
      const p = await api<Page>(`/api/audit?limit=50${before ? `&before_id=${before}` : ''}`)
      setRows((r) => (before ? [...r, ...p.items] : p.items))
      setNext(p.next_before_id)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoaded(true)
    }
  }, [])

  useEffect(() => {
    load(null)
  }, [load])

  return (
    <div>
      <PageHeader title={tr('Audit Logs')} subtitle={tr('Append-only record of every security-relevant action')} />
      <Card>
        {error && <ErrorNote>{error}</ErrorNote>}
        {!loaded && <Loading />}
        {loaded && !error && rows.length === 0 && <EmptyState title={tr('No audit events yet')} />}
        {rows.length > 0 && (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead>
                <tr>
                  <Heads cols={["Time (UTC)", "Actor", "Action", "Target", "Outcome", "IP", "Details"]} />
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id} className={table.tr}>
                    <td className={`${table.td} whitespace-nowrap text-ink-2 tabular-nums`}>{when(r.at)}</td>
                    <td className={`${table.td} font-medium`}>{r.actor_username}</td>
                    <td className={`${table.td} font-mono text-xs`}>{r.action}</td>
                    <td className={`${table.td} font-mono text-xs text-ink-2`}>{r.target_type ? `${r.target_type}:${r.target_id ?? ""}` : ""}</td>
                    <td className={table.td}><Badge tone={OUTCOME[r.outcome]}>{trServer(r.outcome)}</Badge></td>
                    <td className={`${table.td} font-mono text-xs text-ink-2`}>{r.source_ip ?? ""}</td>
                    <td className={table.td}>
                      {Object.keys(r.details).length > 0 && (
                        <details>
                          <summary className="cursor-pointer text-action-text">{tr('view')}</summary>
                          <pre className="mt-1 max-w-md overflow-x-auto rounded-1 bg-surface-0 p-2 text-xs">{JSON.stringify(r.details, null, 2)}</pre>
                        </details>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {next !== null && (
          <div className="mt-4 flex justify-center">
            <Button onClick={() => load(next)}>
              <ChevronDown className="size-4" aria-hidden /> {tr('Load older')}
            </Button>
          </div>
        )}
      </Card>
    </div>
  )
}
