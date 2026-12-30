import { useEffect, useState } from 'react'
import { api } from '../api'
import { Button, Card, field } from '../ui'
import type { Integration } from '../soc'

/** TheHive, Cortex and Shuffle on one incident. Each result lands on the timeline. */
export function IncidentConnectors({ id, ips, canWrite, onChanged }: { id: string; ips: string[]; canWrite: boolean; onChanged: () => void }) {
  const [on, setOn] = useState<Record<string, boolean>>({})
  const [ip, setIp] = useState(ips[0] ?? '')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')

  useEffect(() => {
    api<Integration[]>('/api/integrations')
      .then((l) => setOn(Object.fromEntries(l.map((i) => [i.name, i.status === 'configured']))))
      .catch(() => setOn({}))
  }, [])

  async function send(name: string, body: object = {}) {
    setBusy(name)
    setError('')
    try {
      await api(`/api/incidents/${id}/${name}`, { method: 'POST', body: JSON.stringify(body) })
      onChanged()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy('')
    }
  }

  const off = (name: string) => !canWrite || !!busy || !on[name]
  const hint = (name: string) => (on[name] ? undefined : 'Not configured: see the Integrations page')
  return (
    <Card title="Connectors">
      <p className="mb-3 text-xs text-ink-3">Sends incident context out of ARES. None of these runs a response action.</p>
      {error && <p role="alert" className="mb-2 text-state-fail">{error}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <Button disabled={off('thehive')} title={hint('thehive')} onClick={() => send('thehive')}>
          {busy === 'thehive' ? 'Exporting…' : 'Export to TheHive'}
        </Button>
        <Button disabled={off('shuffle')} title={hint('shuffle')} onClick={() => send('shuffle')}>
          {busy === 'shuffle' ? 'Sending…' : 'Send to Shuffle'}
        </Button>
        <span className="mx-1 h-5 w-px bg-line-1" aria-hidden />
        <select className={`${field} w-48! font-mono`} value={ip} onChange={(e) => setIp(e.target.value)} disabled={ips.length === 0} aria-label="IP for Cortex">
          {ips.length === 0 && <option value="">no IPs on this incident</option>}
          {ips.map((i) => <option key={i}>{i}</option>)}
        </select>
        <Button disabled={off('cortex') || !ip} title={hint('cortex')} onClick={() => send('cortex', { ip })}>
          {busy === 'cortex' ? 'Analyzing…' : 'Run Cortex analyzer'}
        </Button>
      </div>
    </Card>
  )
}
