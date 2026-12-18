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
  created_by_username: string
  created_at: string
  updated_at: string
  resolved_at: string | null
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

export const SEV_TONE: Record<Severity | 'info', Tone> = { info: 'grey', low: 'blue', medium: 'amber', high: 'red', critical: 'red' }
export const STATUS_TONE: Record<Status, Tone> = { open: 'cyan', investigating: 'amber', contained: 'blue', resolved: 'green', closed: 'grey' }

/** Mirrors the server's status machine; the server still decides. */
export const NEXT_STATUS: Record<Status, Status[]> = {
  open: ['investigating', 'resolved'],
  investigating: ['contained', 'resolved'],
  contained: ['resolved'],
  resolved: ['closed', 'investigating'],
  closed: [],
}

export const incNo = (n: number) => `INC-${n}`
export const when = (iso: string) => new Date(iso).toLocaleString()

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
  virustotal: 'VirusTotal', otx: 'AlienVault OTX', abuseipdb: 'AbuseIPDB',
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

export const VERDICT_TONE: Record<string, Tone> = { malicious: 'red', suspicious: 'amber', harmless: 'green', unknown: 'grey' }
