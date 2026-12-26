import React, { Component, Suspense, lazy, useState } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { Menu, X } from 'lucide-react';
import { Sidebar } from './components/Sidebar';
import { AuthProvider, ProtectedRoute } from './core/auth/AuthContext';

const Login = lazy(() => import('./pages/Login').then((m) => ({ default: m.Login })));
const Register = lazy(() => import('./pages/Register').then((m) => ({ default: m.Register })));
const VerifyEmail = lazy(() =>
  import('./pages/VerifyEmail').then((m) => ({ default: m.VerifyEmail })),
);
const Dashboard = lazy(() => import('./pages/Dashboard').then((m) => ({ default: m.Dashboard })));
const Devices = lazy(() => import('./pages/Devices').then((m) => ({ default: m.Devices })));
const Agents = lazy(() => import('./pages/Agents').then((m) => ({ default: m.Agents })));
const AgentDetail = lazy(() =>
  import('./pages/AgentDetail').then((m) => ({ default: m.AgentDetail })),
);
const Policies = lazy(() => import('./pages/Policies').then((m) => ({ default: m.Policies })));
const Reports = lazy(() => import('./pages/Reports').then((m) => ({ default: m.Reports })));
const Settings = lazy(() => import('./pages/Settings').then((m) => ({ default: m.Settings })));
const Student = lazy(() => import('./pages/Student').then((m) => ({ default: m.Student })));

export function RouteLoadingFallback() {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex min-h-screen items-center justify-center bg-dark-900 text-text-secondary text-sm"
    >
      Loading view...
    </div>
  );
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class RouteErrorBoundary extends Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    return {
      hasError: true,
      message: error instanceof Error ? error.message : 'An unexpected rendering error occurred.',
    };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="flex min-h-screen flex-col items-center justify-center bg-dark-900 p-6 text-center text-text-primary"
        >
          <h1 className="text-xl font-semibold mb-2">Something went wrong</h1>
          <p className="text-sm text-text-secondary mb-4">{this.state.message}</p>
          <button
            type="button"
            onClick={() => this.setState({ hasError: false, message: '' })}
            className="rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-600"
          >
            Retry
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

function AdminLayout({ children }: { children: React.ReactNode }) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  return (
    <ProtectedRoute>
      <div className="flex h-screen bg-dark-900 overflow-hidden">
        {/* Desktop Sidebar */}
        <div className="hidden md:flex">
          <Sidebar />
        </div>

        {/* Mobile Drawer Sidebar (T0K-FE-022) */}
        {mobileNavOpen && (
          <div className="fixed inset-0 z-50 flex md:hidden">
            <div
              className="fixed inset-0 bg-black/70"
              aria-hidden="true"
              onClick={() => setMobileNavOpen(false)}
            />
            <div className="relative z-10 flex">
              <Sidebar onNavigate={() => setMobileNavOpen(false)} />
              <button
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setMobileNavOpen(false)}
                className="m-2 h-10 w-10 rounded-lg bg-dark-800 text-text-primary flex items-center justify-center"
              >
                <X size={20} />
              </button>
            </div>
          </div>
        )}

        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          <header className="md:hidden flex items-center gap-3 px-4 py-3 bg-dark-950 border-b border-dark-700">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileNavOpen(true)}
              className="p-2 rounded-md bg-dark-800 text-text-primary"
            >
              <Menu size={18} />
            </button>
            <span className="text-sm font-semibold text-text-primary">Veyonix Control Center</span>
          </header>
          <main className="flex-1 overflow-auto p-4 md:p-6">{children}</main>
        </div>
      </div>
    </ProtectedRoute>
  );
}

export function AppRoutes() {
  return (
    <RouteErrorBoundary>
      <Suspense fallback={<RouteLoadingFallback />}>
        <Routes>
          <Route path="/" element={<Login />} />
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route path="/verify-email" element={<VerifyEmail />} />
          <Route
            path="/student"
            element={
              <ProtectedRoute>
                <Student />
              </ProtectedRoute>
            }
          />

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
      </Suspense>
    </RouteErrorBoundary>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <Router>
        <AppRoutes />
      </Router>
    </AuthProvider>
  );
}
