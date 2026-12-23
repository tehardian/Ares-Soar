import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, useAuth } from './auth'
import { Layout } from './Layout'
import { ALL_ITEMS, BUILT } from './nav'
import { Login } from './pages/Login'
import { AuditLogs } from './pages/AuditLogs'
import { Overview } from './pages/Overview'
import { Placeholder } from './pages/Placeholder'
import { Users } from './pages/Users'
import { Incidents } from './pages/Incidents'
import { IncidentDetail } from './pages/IncidentDetail'
import { LiveMonitoring } from './pages/LiveMonitoring'
import { Integrations } from './pages/Integrations'
import { ThreatIntel } from './pages/ThreatIntel'
import { ResponseCenter } from './pages/Response'
import { EvidenceRegistry } from './pages/Evidence'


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
            {ALL_ITEMS
              .filter((i) => !BUILT.includes(i.path))
              .map((i) => (
                <Route key={i.path} path={i.path} element={<Placeholder title={i.label} phase={i.phase} />} />
              ))}
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  )
}
