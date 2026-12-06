import type { ButtonHTMLAttributes, ReactNode } from 'react'
import type { LucideIcon } from 'lucide-react'

const BUTTON = {
  primary: 'bg-brand text-white hover:bg-brand/90',
  outline: 'border border-line bg-panel-2 hover:bg-line/60',
  ghost: 'text-muted hover:bg-panel-2 hover:text-fg',
}

export function Button({
  variant = 'outline',
  className = '',
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: keyof typeof BUTTON }) {
  return (
    <button
      className={`inline-flex items-center justify-center gap-2 rounded-md px-3 py-1.5 font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${BUTTON[variant]} ${className}`}
      {...props}
    />
  )
}

/** Shared class for inputs and selects. */
export const field =
  'w-full rounded-md border border-line bg-panel-2 px-3 py-1.5 text-fg placeholder:text-muted/60 focus:border-brand focus:outline-none disabled:opacity-50'

const TONE = {
  cyan: 'bg-accent/10 text-accent ring-accent/30',
  grey: 'bg-line/40 text-muted ring-line',
  green: 'bg-ok/10 text-ok ring-ok/30',
  red: 'bg-danger/10 text-danger ring-danger/30',
  amber: 'bg-warn/10 text-warn ring-warn/30',
  blue: 'bg-brand/10 text-brand ring-brand/30',
}
export type Tone = keyof typeof TONE

export function Badge({ tone = 'grey', children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${TONE[tone]}`}>
      {children}
    </span>
  )
}

export function Card({
  title,
  icon: Icon,
  action,
  children,
  className = '',
}: {
  title?: string
  icon?: LucideIcon
  action?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={`rounded-xl border border-line bg-panel p-5 ${className}`}>
      {(title || action) && (
        <header className="mb-4 flex items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-muted">
            {Icon && <Icon className="size-4" aria-hidden />}
            {title}
          </h2>
          {action}
        </header>
      )}
      {children}
    </section>
  )
}

export function EmptyState({ icon: Icon, title, hint }: { icon: LucideIcon; title: string; hint?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-8 text-center">
      <Icon className="size-8 text-line" aria-hidden />
      <p className="font-medium text-fg/80">{title}</p>
      {hint && <p className="text-xs text-muted">{hint}</p>}
    </div>
  )
}

export function StatusDot({ ok }: { ok: boolean | null }) {
  const color = ok === null ? 'bg-muted' : ok ? 'bg-ok' : 'bg-danger'
  return (
    <span className="relative inline-flex size-2.5" aria-hidden>
      {ok && <span className={`absolute inline-flex size-full animate-ping rounded-full opacity-40 ${color}`} />}
      <span className={`relative inline-flex size-2.5 rounded-full ${color}`} />
    </span>
  )
}

export function PageHeader({ title, subtitle, icon: Icon }: { title: string; subtitle?: string; icon?: LucideIcon }) {
  return (
    <div className="mb-6 flex items-center gap-3">
      {Icon && (
        <div className="grid size-10 place-items-center rounded-lg bg-brand/10 text-brand ring-1 ring-brand/20">
          <Icon className="size-5" aria-hidden />
        </div>
      )}
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="text-muted">{subtitle}</p>}
      </div>
    </div>
  )
}

/** Table classes, kept as strings so pages stay plain <table> markup. */
export const table = {
  wrap: 'overflow-x-auto rounded-lg border border-line',
  table: 'w-full text-left text-[13px]',
  th: 'sticky top-0 bg-panel-2 px-3 py-2 text-xs font-semibold uppercase tracking-wider text-muted',
  tr: 'border-t border-line hover:bg-panel-2/60',
  td: 'px-3 py-2 align-top',
}
