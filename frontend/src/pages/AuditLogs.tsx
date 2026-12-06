import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'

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

const OUTCOME = { success: 'green', failure: 'red', denied: 'amber' } as const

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
      <h1>Audit Logs</h1>
      <div className="panel">
        {error && <div className="error" role="alert">{error}</div>}
        {loaded && !error && rows.length === 0 && <div className="empty">No audit events yet.</div>}
        {rows.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>IP</th><th>Details</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td>{new Date(r.at).toLocaleString()}</td>
                  <td>{r.actor_username}</td>
                  <td>{r.action}</td>
                  <td>{r.target_type ? `${r.target_type}:${r.target_id ?? ''}` : ''}</td>
                  <td><span className={`badge ${OUTCOME[r.outcome]}`}>{r.outcome}</span></td>
                  <td>{r.source_ip ?? ''}</td>
                  <td>
                    {Object.keys(r.details).length > 0 && (
                      <details>
                        <summary>view</summary>
                        <pre>{JSON.stringify(r.details, null, 2)}</pre>
                      </details>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {next !== null && (
          <button onClick={() => load(next)} style={{ marginTop: 12 }}>Load older</button>
        )}
      </div>
    </div>
  )
}
