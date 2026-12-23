import { Card, EmptyState, PageHeader } from '../ui'

export function Placeholder({ title, phase }: { title: string; phase: number }) {
  return (
    <div>
      <PageHeader title={title} />
      <Card>
        <EmptyState title={`Planned for Phase ${phase}`} hint="No data yet." />
      </Card>
    </div>
  )
}
