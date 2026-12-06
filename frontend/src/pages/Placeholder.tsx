export function Placeholder({ title, phase }: { title: string; phase: number }) {
  return (
    <div>
      <h1>{title}</h1>
      <div className="panel empty">Planned for Phase {phase}. No data yet.</div>
    </div>
  )
}
