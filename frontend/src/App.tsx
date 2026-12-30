import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, useAuth } from './auth'
import { Layout } from './Layout'
import { Login } from './pages/Login'
import { AuditLogs } from './pages/AuditLogs'
import { Overview } from './pages/Overview'
import { Users } from './pages/Users'
import { Incidents } from './pages/Incidents'
import { IncidentDetail } from './pages/IncidentDetail'
import { LiveMonitoring } from './pages/LiveMonitoring'
import { Integrations } from './pages/Integrations'
import { ThreatIntel } from './pages/ThreatIntel'
import { ResponseCenter } from './pages/Response'
import { EvidenceRegistry } from './pages/Evidence'
import { Agents, AttackGraph, NetworkMonitoring } from './pages/Inventory'
import { WorkflowExecutions } from './pages/Automation'
import { Playbooks } from './pages/Playbooks'
import { AiAnalyst, DigitalForensics } from './pages/Investigation'
import { Settings } from './pages/Settings'


function Protected() {
  const { user, loading } = useAuth()
  if (loading) return null
  return user ? <Layout /> : <Navigate to="/login" replace />
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<Protected />}>
            <Route path="/" element={<Overview />} />
            <Route path="/audit" element={<AuditLogs />} />
            <Route path="/users" element={<Users />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/incidents/:id" element={<IncidentDetail />} />
            <Route path="/live" element={<LiveMonitoring />} />
            <Route path="/integrations" element={<Integrations />} />
            <Route path="/intel" element={<ThreatIntel />} />
            <Route path="/response" element={<ResponseCenter />} />
            <Route path="/evidence" element={<EvidenceRegistry />} />
            <Route path="/graph" element={<AttackGraph />} />
            <Route path="/playbooks" element={<Playbooks />} />
            <Route path="/executions" element={<WorkflowExecutions />} />
            <Route path="/analyst" element={<AiAnalyst />} />
            <Route path="/forensics" element={<DigitalForensics />} />
            <Route path="/agents" element={<Agents />} />
            <Route path="/network" element={<NetworkMonitoring />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  )
}
