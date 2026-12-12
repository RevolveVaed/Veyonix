import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { Sidebar } from './components/Sidebar';
import { AuthProvider, ProtectedRoute } from './core/auth/AuthContext';
import { Login } from './pages/Login';
import { Register } from './pages/Register';
import { Dashboard } from './pages/Dashboard';
import { Devices } from './pages/Devices';
import { Agents } from './pages/Agents';
import { AgentDetail } from './pages/AgentDetail';
import { Policies } from './pages/Policies';
import { Reports } from './pages/Reports';
import { Settings } from './pages/Settings';
import { Student } from './pages/Student';

function AdminLayout({ children }: { children: React.ReactNode }) {
  return (
    <ProtectedRoute>
      <div className="flex h-screen bg-dark-900">
        <Sidebar />
        <main className="flex-1 overflow-auto p-6">{children}</main>
      </div>
    </ProtectedRoute>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <Router>
        <Routes>
          <Route path="/" element={<Login />} />
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route path="/student" element={<Student />} />

          <Route
            path="/dashboard"
            element={
              <AdminLayout>
                <Dashboard />
              </AdminLayout>
            }
          />
          <Route
            path="/devices"
            element={
              <AdminLayout>
                <Devices />
              </AdminLayout>
            }
          />
          <Route
            path="/agents"
            element={
              <AdminLayout>
                <Agents />
              </AdminLayout>
            }
          />
          <Route
            path="/agents/:id"
            element={
              <AdminLayout>
                <AgentDetail />
              </AdminLayout>
            }
          />
          <Route
            path="/policies"
            element={
              <AdminLayout>
                <Policies />
              </AdminLayout>
            }
          />
          <Route
            path="/reports"
            element={
              <AdminLayout>
                <Reports />
              </AdminLayout>
            }
          />
          <Route
            path="/settings"
            element={
              <AdminLayout>
                <Settings />
              </AdminLayout>
            }
          />

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Router>
    </AuthProvider>
  );
}
