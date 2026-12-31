import type { ButtonHTMLAttributes, ReactNode } from 'react'
import { Check, X } from 'lucide-react'
import { tr, trServer, type Key } from './i18n'

/*
 * ARES SOAR components. Rules live in the "ARES SOAR" design system artifact:
 * blue = act, cyan = machine data, mono for machine values, 2px/4px corners, nothing moves by itself.
 */

const BUTTON = {
  primary: 'border-transparent bg-action text-action-ink hover:bg-action-hover',
  outline: 'border-line-2 bg-surface-2 text-ink-1 hover:bg-surface-3',
  ghost: 'border-transparent text-ink-2 hover:bg-surface-3 hover:text-ink-1',
}

/** One primary per view; table-row actions are outline. Simulated actions say "(dry run)" in the label. */
export function Button({
  variant = 'outline',
  className = '',
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: keyof typeof BUTTON }) {
  return (
    <button
      className={`inline-flex h-7 items-center justify-center gap-2 rounded-1 border px-3 font-medium whitespace-nowrap transition-colors duration-100 disabled:cursor-not-allowed disabled:opacity-45 [&_svg]:size-3.5 ${BUTTON[variant]} ${className}`}
      {...props}
    />
  )
}

/** Shared class for inputs, selects and textareas: 28px tall for single-line controls. Add `font-mono text-xs` for machine values. */
export const field =
  'w-full rounded-1 border border-line-2 bg-surface-2 px-2 py-[3px] leading-5 text-ink-1 placeholder:text-ink-3 focus:border-transparent focus:outline-2 focus:outline-focus disabled:opacity-45'

/** Mono uppercase field label. */
export const label = 'mb-1 block font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-ink-2'

const TONE = {
  neutral: 'bg-surface-3 text-ink-2',
  signal: 'bg-signal-tint text-signal',
  action: 'bg-action-tint text-action-text',
  ok: 'bg-state-ok-tint text-state-ok',
  warn: 'bg-sev-medium-tint text-sev-medium',
  fail: 'bg-sev-critical-tint text-sev-critical',
}
/**
 * signal: new or observed, waiting for a person · warn: needs a human decision · action: ARES or a person acted ·
 * ok: checked and true · fail: checked and false · neutral: inert.
 */
export type Tone = keyof typeof TONE

/** Each tone has its own glyph so state never rests on colour alone. */
function Glyph({ tone }: { tone: Tone }) {
  if (tone === 'ok') return <Check className="size-2.5 shrink-0" strokeWidth={3} aria-hidden />
  if (tone === 'fail') return <X className="size-2.5 shrink-0" strokeWidth={3} aria-hidden />
  if (tone === 'warn') return <span className="size-1.5 shrink-0 rounded-full ring-[1.5px] ring-current" aria-hidden />
  return <span className="size-1.5 shrink-0 bg-current" aria-hidden />
}

/** A machine state in the server's words. Not for severity: use SeverityMark. */
export function Badge({ tone = 'neutral', plain = false, children }: { tone?: Tone; plain?: boolean; children: ReactNode }) {
  return (
    <span
      className={`inline-flex h-5 items-center gap-1.5 rounded-1 px-1.5 font-mono text-[11px] leading-none font-medium tracking-[0.06em] whitespace-nowrap uppercase ${TONE[tone]}`}
    >
      {!plain && <Glyph tone={tone} />}
      {children}
    </span>
  )
}

export type SeverityLevel = 'info' | 'low' | 'medium' | 'high' | 'critical'

const SEV: Record<SeverityLevel, { bars: number; color: string }> = {
  info: { bars: 0, color: 'text-sev-info' },
  low: { bars: 1, color: 'text-sev-low' },
  medium: { bars: 2, color: 'text-sev-medium' },
  high: { bars: 3, color: 'text-sev-high' },
  critical: { bars: 4, color: 'text-sev-critical' },
}
const BAR_H = ['h-[5px]', 'h-[7px]', 'h-[10px]', 'h-3']

/** Severity as four bars filled to the level plus the word (or children, e.g. a count). */
export function SeverityMark({ level, children }: { level: SeverityLevel; children?: ReactNode }) {
  const s = SEV[level]
  return (
    <span className={`inline-flex items-center gap-2 font-mono text-[11px] leading-none font-medium tracking-[0.06em] whitespace-nowrap uppercase ${s.color}`}>
      <span className="inline-flex h-3 items-end gap-0.5" aria-hidden>
        {BAR_H.map((h, i) => (
          <i key={h} className={`w-[3px] rounded-[1px] ${h} ${i < s.bars ? 'bg-current' : 'bg-line-1'}`} />
        ))}
      </span>
      {children ?? trServer(level)}
    </span>
  )
}

/** Marks anything simulated. With children it is a banner saying what did not happen; without, an inline tag. */
export function DryRun({ children }: { children?: ReactNode }) {
  const tag = (
    <span className="shrink-0 border border-dry-run bg-surface-0 px-1.5 py-px font-mono text-[11px] leading-4 font-medium tracking-[0.06em] text-ink-1 uppercase">
      {tr('Dry run')}
    </span>
  )
  if (!children) return tag
  return (
    <div className="flex items-center gap-3 border border-dashed border-dry-run bg-[repeating-linear-gradient(-45deg,var(--color-surface-1)_0_6px,var(--color-surface-2)_6px_12px)] px-3 py-2">
      {tag}
      <span className="text-xs leading-4 text-ink-1">{children}</span>
    </div>
  )
}

/** Flat panel with a hairline edge. Pass `flush` when the body is a table. */
export function Card({
  title,
  action,
  flush = false,
  children,
  className = '',
}: {
  title?: string
  action?: ReactNode
  flush?: boolean
  children: ReactNode
  className?: string
}) {
  return (
    <section className={`rounded-2 border border-line-1 bg-surface-1 ${className}`}>
      {(title || action) && (
        <header className="flex h-10 items-center justify-between gap-2 border-b border-line-1 px-4">
          <h2 className="text-sm font-semibold">{title}</h2>
          {action}
        </header>
      )}
      <div className={flush ? '' : 'p-4'}>{children}</div>
    </section>
  )
}

/** A measured number with its source. Pass `value={null}` when there is no data; `source` then says why. */
export function Metric({ value, source }: { value: ReactNode | null; source: ReactNode }) {
  return (
    <div>
      <p className={`font-mono text-[28px] leading-8 font-medium tracking-[-0.02em] tabular-nums ${value === null ? 'text-ink-3' : ''}`}>
        {value ?? '—'}
      </p>
      <p className="mt-1 text-xs leading-4 text-ink-2">{source}</p>
    </div>
  )
}

/** No data: a plain fact plus why, and optionally one way to fix it. No illustration. */
export function EmptyState({ title, hint, action }: { title: string; hint?: ReactNode; action?: ReactNode }) {
  return (
    <div className="px-4 py-8 text-center">
      <p className="font-medium">{title}</p>
      {hint && <p className="mt-1 text-xs leading-4 text-ink-2">{hint}</p>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  )
}

/** A failed request or rejected input, always in the same box. */
export function ErrorNote({ children, className = '' }: { children: ReactNode; className?: string }) {
  return (
    <p role="alert" className={`rounded-1 border border-state-fail/40 bg-sev-critical-tint px-3 py-2 text-state-fail ${className}`}>
      {children}
    </p>
  )
}

/** File picker that looks like an outline Button. Picking the same file twice fires again. */
export function FileButton({ onPick, busy = false, children }: { onPick: (file: File) => void; busy?: boolean; children: ReactNode }) {
  return (
    <label className={`inline-flex h-7 cursor-pointer items-center rounded-1 border px-3 font-medium focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-focus ${BUTTON.outline} ${busy ? 'pointer-events-none opacity-45' : ''}`}>
      {children}
      <input
        type="file" className="sr-only" disabled={busy}
        onChange={(e) => {
          const file = e.target.files?.[0]
          e.target.value = ''
          if (file) onPick(file)
        }}
      />
    </label>
  )
}

/** Shown until the first response arrives, so a table never looks empty while it loads. */
export function Loading() {
  return <p role="status" className="px-4 py-8 text-center text-ink-2">{tr('Loading…')}</p>
}

/** Square health indicator. Never shown without a label; never animated. null = unknown or checking. */
export function StatusDot({ ok }: { ok: boolean | null }) {
  const color = ok === null ? 'bg-ink-3' : ok ? 'bg-state-ok' : 'bg-state-fail'
  return <span className={`inline-block size-2 shrink-0 rounded-[1px] ${color}`} aria-hidden />
}

/** Page title block (the top bar carries the breadcrumb): title, one-line purpose, optional actions. */
export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4 border-b border-line-1 pb-4">
      <div>
        <h1 className="text-xl leading-7 font-semibold tracking-[-0.01em]">{title}</h1>
        {subtitle && <p className="mt-0.5 text-ink-2">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  )
}

/** Header cells of a table, translated. An empty string is a column without a name. */
export function Heads({ cols }: { cols: (Key | '')[] }) {
  return cols.map((h) => <th key={h} className={table.th}>{h && tr(h)}</th>)
}

/** Table classes, kept as strings so pages stay plain <table> markup. Machine values: `table.mono`. */
export const table = {
  wrap: 'overflow-x-auto rounded-2 border border-line-1',
  /** Instead of `wrap` inside a `flush` Card, which already draws the edge. */
  flush: 'overflow-x-auto rounded-2',
  table: 'w-full text-left text-[13px]',
  th: 'sticky top-0 h-8 whitespace-nowrap bg-surface-2 px-3 font-mono text-[11px] font-medium uppercase tracking-[0.06em] text-ink-2',
  tr: 'border-t border-line-1 hover:bg-surface-3',
  td: 'h-8 px-3 py-1.5 align-middle',
  mono: 'font-mono text-xs tabular-nums',
}
