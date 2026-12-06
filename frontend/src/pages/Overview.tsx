import { useEffect, useState } from 'react'
import { api } from '../api'
import { useReady } from '../Layout'

type Integration = { name: string; status: 'configured' | 'not_configured' }

const PLANNED = [
  { title: 'Open incidents', phase: 2 },
  { title: 'Alerts ingested (24h)', phase: 3 },
  { title: 'MTTD / MTTR', phase: 7 },
]

export function Overview() {
  const ready = useReady()
  const [integrations, setIntegrations] = useState<Integration[] | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    api<Integration[]>('/api/integrations').then(setIntegrations).catch((e) => setError(e.message))
  }, [])

  return (
    <div>
      <h1>Overview</h1>
      <div className="grid">
        <section className="panel">
          <h2>Platform readiness</h2>
          <span className={`dot ${ready.ok === null ? 'unknown' : ready.ok ? 'ok' : 'bad'}`} /> {ready.detail}
        </section>
        {PLANNED.map((p) => (
          <section className="panel" key={p.title}>
            <h2>{p.title}</h2>
            <div className="empty">No data yet: available after Phase {p.phase}.</div>
          </section>
        ))}
      </div>
      <section className="panel">
        <h2>Integrations</h2>
        {error && <div className="error">{error}</div>}
        {integrations && (
          <table>
            <tbody>
              {integrations.map((i) => (
                <tr key={i.name}>
                  <td>{i.name}</td>
                  <td>
                    <span className={`badge ${i.status === 'configured' ? 'cyan' : 'grey'}`}>{i.status}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  )
}
