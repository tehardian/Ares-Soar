import { Construction, type LucideIcon } from 'lucide-react'
import { Card, EmptyState, PageHeader } from '../ui'

export function Placeholder({ title, phase, icon }: { title: string; phase: number; icon: LucideIcon }) {
  return (
    <div>
      <PageHeader title={title} icon={icon} />
      <Card>
        <EmptyState icon={Construction} title={`Planned for Phase ${phase}`} hint="No data yet." />
      </Card>
    </div>
  )
}
