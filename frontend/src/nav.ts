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

export type NavItem = { label: string; path: string; phase: number; icon: LucideIcon; roles?: Role[] }
export type NavGroup = { group: string; items: NavItem[] }

export const NAV: NavGroup[] = [
  {
    group: 'Command Center',
    items: [
      { label: 'Overview', path: '/', phase: 1, icon: LayoutDashboard },
      { label: 'Live Monitoring', path: '/live', phase: 2, icon: Activity },
    ],
  },
  {
    group: 'Threat Operations',
    items: [
      { label: 'Incidents', path: '/incidents', phase: 2, icon: Siren },
      { label: 'Threat Intelligence', path: '/intel', phase: 4, icon: Radar },
      { label: 'Attack Graph', path: '/graph', phase: 4, icon: Share2 },
    ],
  },
  {
    group: 'Automation',
    items: [
      { label: 'Playbooks', path: '/playbooks', phase: 5, icon: Workflow },
      { label: 'Workflow Executions', path: '/executions', phase: 5, icon: ListChecks },
      { label: 'Response Center', path: '/response', phase: 5, icon: ShieldAlert },
    ],
  },
  {
    group: 'Investigation',
    items: [
      { label: 'AI Security Analyst', path: '/analyst', phase: 6, icon: Bot },
      { label: 'Digital Forensics', path: '/forensics', phase: 6, icon: Microscope },
      { label: 'Evidence Registry', path: '/evidence', phase: 6, icon: Archive },
    ],
  },
  {
    group: 'Infrastructure',
    items: [
      { label: 'Integrations', path: '/integrations', phase: 3, icon: Plug },
      { label: 'Agents', path: '/agents', phase: 3, icon: Cpu },
      { label: 'Network Monitoring', path: '/network', phase: 3, icon: Network },
    ],
  },
  {
    group: 'Administration',
    items: [
      { label: 'Users and Roles', path: '/users', phase: 1, icon: Users, roles: ['admin'] },
      { label: 'Audit Logs', path: '/audit', phase: 1, icon: ScrollText, roles: ['admin', 'analyst'] },
      { label: 'Settings', path: '/settings', phase: 1, icon: Settings },
    ],
  },
]

export const ALL_ITEMS = NAV.flatMap((g) => g.items)

/** Paths with a real page; the rest render a placeholder and show their phase tag. */
export const BUILT = ['/', '/live', '/incidents', '/intel', '/response', '/integrations', '/users', '/audit', '/evidence']
