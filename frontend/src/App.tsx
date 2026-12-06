import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, useAuth } from './auth'
import { Layout } from './Layout'
import { NAV } from './nav'
import { Login } from './pages/Login'
import { Placeholder } from './pages/Placeholder'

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
            {NAV.flatMap((g) => g.items).map((i) => (
              <Route key={i.path} path={i.path} element={<Placeholder title={i.label} phase={i.phase} />} />
            ))}
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  )
}
