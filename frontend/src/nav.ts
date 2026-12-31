import {
  Activity,
  Archive,
  Bot,
  Cpu,
  LayoutDashboard,
  ListChecks,
  Microscope,
  Network,
  Plug,
  Radar,
  ScrollText,
  Settings,
  Share2,
  ShieldAlert,
  Siren,
  Users,
  Workflow,
  type LucideIcon,
} from 'lucide-react'
import type { Role } from './api'
import type { Key } from './i18n'

/** Labels are English keys; Layout translates them. */
export type NavItem = { label: Key; path: string; icon: LucideIcon; roles?: Role[] }
export type NavGroup = { group: Key; items: NavItem[] }

/** The server refuses the data behind these pages to anyone else. */
const STAFF: Role[] = ['admin', 'analyst']

export const NAV: NavGroup[] = [
  {
    group: 'Command Center',
    items: [
      { label: 'Overview', path: '/', icon: LayoutDashboard },
      { label: 'Live Monitoring', path: '/live', icon: Activity },
    ],
  },
  {
    group: 'Threat Operations',
    items: [
      { label: 'Incidents', path: '/incidents', icon: Siren },
      { label: 'Threat Intelligence', path: '/intel', icon: Radar, roles: STAFF },
      { label: 'Attack Graph', path: '/graph', icon: Share2 },
    ],
  },
  {
    group: 'Automation',
    items: [
      { label: 'Playbooks', path: '/playbooks', icon: Workflow },
      { label: 'Workflow Executions', path: '/executions', icon: ListChecks },
      { label: 'Response Center', path: '/response', icon: ShieldAlert, roles: STAFF },
    ],
  },
  {
    group: 'Investigation',
    items: [
      { label: 'AI Security Analyst', path: '/analyst', icon: Bot, roles: STAFF },
      { label: 'Digital Forensics', path: '/forensics', icon: Microscope, roles: STAFF },
      { label: 'Evidence Registry', path: '/evidence', icon: Archive, roles: STAFF },
    ],
  },
  {
    group: 'Infrastructure',
    items: [
      { label: 'Integrations', path: '/integrations', icon: Plug, roles: STAFF },
      { label: 'Agents', path: '/agents', icon: Cpu },
      { label: 'Network Monitoring', path: '/network', icon: Network },
    ],
  },
  {
    group: 'Administration',
    items: [
      { label: 'Users and Roles', path: '/users', icon: Users, roles: ['admin'] },
      { label: 'Audit Logs', path: '/audit', icon: ScrollText, roles: STAFF },
      { label: 'Settings', path: '/settings', icon: Settings },
    ],
  },
]

export const ALL_ITEMS = NAV.flatMap((g) => g.items)

export const mayOpen = (i: NavItem, role: Role) => !i.roles || i.roles.includes(role)
