import type { Role } from './api'

export type NavItem = { label: string; path: string; phase: number; roles?: Role[] }
export type NavGroup = { group: string; items: NavItem[] }

export const NAV: NavGroup[] = [
  {
    group: 'Command Center',
    items: [
      { label: 'Overview', path: '/', phase: 1 },
      { label: 'Live Monitoring', path: '/live', phase: 2 },
    ],
  },
  {
    group: 'Threat Operations',
    items: [
      { label: 'Incidents', path: '/incidents', phase: 2 },
      { label: 'Threat Intelligence', path: '/intel', phase: 4 },
      { label: 'Attack Graph', path: '/graph', phase: 4 },
    ],
  },
  {
    group: 'Automation',
    items: [
      { label: 'Playbooks', path: '/playbooks', phase: 5 },
      { label: 'Workflow Executions', path: '/executions', phase: 5 },
      { label: 'Response Center', path: '/response', phase: 5 },
    ],
  },
  {
    group: 'Investigation',
    items: [
      { label: 'AI Security Analyst', path: '/analyst', phase: 6 },
      { label: 'Digital Forensics', path: '/forensics', phase: 6 },
      { label: 'Evidence Registry', path: '/evidence', phase: 6 },
    ],
  },
  {
    group: 'Infrastructure',
    items: [
      { label: 'Integrations', path: '/integrations', phase: 3 },
      { label: 'Agents', path: '/agents', phase: 3 },
      { label: 'Network Monitoring', path: '/network', phase: 3 },
    ],
  },
  {
    group: 'Administration',
    items: [
      { label: 'Users and Roles', path: '/users', phase: 1, roles: ['admin'] },
      { label: 'Audit Logs', path: '/audit', phase: 1, roles: ['admin', 'analyst'] },
      { label: 'Settings', path: '/settings', phase: 1 },
    ],
  },
]
