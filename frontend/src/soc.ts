import { lang, tr } from './i18n'
import type { Tone } from './ui'

export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type Status = 'open' | 'investigating' | 'contained' | 'resolved' | 'closed'

export type EventRow = {
  id: string
  source: string
  source_event_id: string
  occurred_at: string
  received_at: string
  severity: Severity | 'info'
  category: string
  title: string
  host: string | null
  src_ip: string | null
  dst_ip: string | null
  username: string | null
  raw: Record<string, unknown>
}

export type Incident = {
  id: string
  number: number
  title: string
  description: string
  severity: Severity
  status: Status
  confidence: number | null
  assignee_id: string | null
  assignee_username: string | null
  /** null: ARES made it from alerts. */
  created_by: string | null
  created_by_username: string
  created_at: string
  updated_at: string
  resolved_at: string | null
  disposition: 'true_positive' | 'false_positive' | 'benign' | null
}

export type TimelineEntry = {
  id: number
  at: string
  actor_username: string
  kind: string
  body: string
  data: Record<string, unknown>
}

export type Page<T> = { items: T[]; next_before: string | null }

export const SEVERITIES: Severity[] = ['low', 'medium', 'high', 'critical']
export const STATUSES: Status[] = ['open', 'investigating', 'contained', 'resolved', 'closed']

export const STATUS_TONE: Record<Status, Tone> = { open: 'signal', investigating: 'warn', contained: 'action', resolved: 'ok', closed: 'neutral' }

/** Mirrors the server's status machine; the server still decides. */
export const NEXT_STATUS: Record<Status, Status[]> = {
  open: ['investigating', 'resolved'],
  investigating: ['contained', 'resolved'],
  contained: ['resolved'],
  resolved: ['closed', 'investigating'],
  closed: [],
}

export const incNo = (n: number) => `INC-${n}`

/** 75 -> "1m 15s", 7260 -> "2h 1m". */
export function dur(seconds: number) {
  const s = Math.round(seconds)
  if (s < 60) return `${s}s`
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`
}

/** One measured value from /api/metrics: null with a reason when there is nothing to measure. */
export type Measure = { value: number | null; n: number; definition: string; reason: string | null }
export type Metrics = Record<'mttd_seconds' | 'mttd_auto_seconds' | 'mttr_seconds' | 'response_success_rate' | 'rollback_success_rate' | 'false_positive_rate', Measure>
const LOCAL = new Intl.DateTimeFormat(lang, {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
  hourCycle: 'h23', timeZoneName: 'short',
})
// Windows reports Jakarta as Bangkok, which has no short name of its own.
const ZONE_ID: Record<string, string> = { 'GMT+7': 'WIB', 'GMT+8': 'WITA', 'GMT+9': 'WIT' }
/** The browser's own time, always with its zone: `2026-12-23 21:02:11 WIB`. ARES stores and sends UTC. */
export function when(iso: string) {
  const p = Object.fromEntries(LOCAL.formatToParts(new Date(iso)).map((x) => [x.type, x.value]))
  return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second} ${(lang === 'id' && ZONE_ID[p.timeZoneName]) || p.timeZoneName}`
}

/** Builds a query string from the non-empty values. */
export function qs(params: Record<string, string | null | undefined>) {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v) p.set(k, v)
  const s = p.toString()
  return s ? `?${s}` : ''
}

export type Integration = { name: string; status: 'configured' | 'not_configured' | 'disabled'; last_event_at: string | null }

export const INTEGRATION_LABEL: Record<string, string> = {
  wazuh: 'Wazuh', shuffle: 'Shuffle', thehive: 'TheHive', cortex: 'Cortex',
  virustotal: 'VirusTotal', otx: 'AlienVault OTX', abuseipdb: 'AbuseIPDB', telegram: 'Telegram', slack: 'Slack', jira: 'Jira', anthropic: tr('AI analyst (language model)'),
}

export type IntelResult = {
  provider: 'virustotal' | 'otx' | 'abuseipdb'
  status: 'ok' | 'error' | 'rate_limited' | 'not_configured' | 'disabled'
  verdict: 'malicious' | 'suspicious' | 'harmless' | 'unknown' | null
  score: number | null
  summary: Record<string, unknown>
  error: string | null
  looked_up_at: string | null
  cached: boolean
}

export type Analysis = {
  risk: { score: number; level: Severity; factors: { factor: string; points: number; reason: string; available: boolean }[] }
  attack: { techniques: { id: string; name: string; events: number }[]; tactics: string[] }
  indicators: { ip: string; results: IntelResult[] }[]
  related: { event: EventRow; reasons: string[] }[]
}

export const VERDICT_TONE: Record<string, Tone> = { malicious: 'fail', suspicious: 'warn', harmless: 'ok', unknown: 'neutral' }
