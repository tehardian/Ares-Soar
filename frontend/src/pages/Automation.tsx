import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import { useAuth } from '../auth'
import { tr } from '../i18n'
import { Card, EmptyState, Loading, PageHeader, ErrorNote } from '../ui'
import { RunList, useRuns } from './Playbooks'
import { ActionsTable, type ResponseAction } from './Response'

function useActions(on: boolean) {
  const [actions, setActions] = useState<ResponseAction[] | null>(null)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    if (on) api<{ items: ResponseAction[] }>('/api/response/actions?limit=100').then((r) => setActions(r.items)).catch((e) => setError(e.message))
  }, [on])
  useEffect(load, [load])
  return { actions, error, load }
}

export function WorkflowExecutions() {
  const staff = useAuth().user?.role !== 'read_only'
  const { actions, error, load } = useActions(staff)
  const { runs, error: runsError, load: loadRuns } = useRuns('/api/playbook-runs?limit=50')
  const ran = actions?.filter((a) => a.executed_at) ?? []
  return (
    <div className="space-y-4">
      <PageHeader title={tr('Workflow Executions')} subtitle={staff ? tr('Playbook runs step by step, and the response actions that executed') : tr('Playbook runs step by step')} />
      {error && <ErrorNote>{error}</ErrorNote>}
      <Card title={tr('Playbook runs')}>
        {runsError && <ErrorNote className="mb-3">{runsError}</ErrorNote>}
        {!runs ? (
          !runsError && <Loading />
        ) : runs.length === 0 ? (
          <EmptyState title={tr('No playbook has run yet')} hint={tr("Start one from an incident's Playbook card.")} />
        ) : (
          <RunList runs={runs} onChanged={loadRuns} showIncident />
        )}
      </Card>
      {staff && <Card title={actions ? `${tr('Executed response actions')} (${ran.length})` : tr('Executed response actions')}>
        {!actions ? (
          !error && <Loading />
        ) : ran.length === 0 ? (
          <EmptyState title={tr('No executions yet')} hint={tr('A run executes after its request is approved in the Response Center.')} />
        ) : (
          <ActionsTable items={ran} onChanged={load} showIncident />
        )}
      </Card>}
    </div>
  )
}
