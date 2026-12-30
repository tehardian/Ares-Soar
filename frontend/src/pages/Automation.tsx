import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import { Badge, Card, DryRun, EmptyState, Loading, PageHeader, table } from '../ui'
import { ActionsTable, type ResponseAction } from './Response'

type Playbook = { id: string; name: string; action: string; modes: string[]; description: string }

function useActions() {
  const [actions, setActions] = useState<ResponseAction[] | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    api<{ items: ResponseAction[] }>('/api/response/actions?limit=100').then((r) => setActions(r.items)).catch((e) => setError(e.message))
  }, [])
  useEffect(load, [load])
  return { actions, error, load }
}

export function Playbooks() {
  const [items, setItems] = useState<Playbook[] | null>(null)
  const [listError, setListError] = useState('')
  const { actions, error: runsError } = useActions()
  const error = listError || runsError
  useEffect(() => {
    api<{ items: Playbook[] }>('/api/response/playbooks').then((r) => setItems(r.items)).catch((e) => setListError(e.message))
  }, [])
  const runs = (id: string, status?: string) => actions?.filter((a) => a.playbook === id && (!status || a.status === status)).length ?? 0
  return (
    <div className="space-y-4">
      <PageHeader title="Playbooks" subtitle="Response playbooks ARES can run. Request a run from an incident." />
      {error && <p role="alert" className="text-state-fail">{error}</p>}
      <Card flush>
        {!items ? (
          !listError && <Loading />
        ) : items.length === 0 ? (
          <EmptyState title="No playbooks defined" />
        ) : (
          <div className={table.flush}>
            <table className={table.table}>
              <thead><tr>{['Playbook', 'Action', 'Modes', 'Description', 'Runs', 'Verified'].map((h) => <th key={h} className={table.th}>{h}</th>)}</tr></thead>
              <tbody>
                {items.map((p) => (
                  <tr key={p.id} className={table.tr}>
                    <td className={table.td}>{p.name}</td>
                    <td className={`${table.td} ${table.mono}`}>{p.action}</td>
                    <td className={table.td}>{p.modes.map((m) => (m === 'dry_run' ? <DryRun key={m} /> : <Badge key={m}>{m}</Badge>))}</td>
                    <td className={`${table.td} text-ink-2`}>{p.description}</td>
                    <td className={`${table.td} ${table.mono}`}>{actions ? runs(p.id) : '—'}</td>
                    <td className={`${table.td} ${table.mono}`}>{actions ? runs(p.id, 'verified') : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

// shortcut: executions are the response actions (the only workflow ARES runs); list Shuffle runs here once it is integrated.
export function WorkflowExecutions() {
  const { actions, error, load } = useActions()
  const ran = actions?.filter((a) => a.executed_at) ?? []
  return (
    <div className="space-y-4">
      <PageHeader title="Workflow Executions" subtitle="Playbook runs that executed, with their verification and rollback" />
      {error && <p role="alert" className="text-state-fail">{error}</p>}
      <Card title={actions ? `Executed (${ran.length})` : 'Executed'}>
        {!actions ? (
          !error && <Loading />
        ) : ran.length === 0 ? (
          <EmptyState title="No executions yet" hint="A run executes after its request is approved in the Response Center." />
        ) : (
          <ActionsTable items={ran} onChanged={load} showIncident />
        )}
      </Card>
    </div>
  )
}
