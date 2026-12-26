import React, { useCallback, useEffect, useState } from 'react';
import {
  Shield,
  AlertCircle,
  Activity,
  XCircle,
  Clock,
  Loader2,
  RefreshCw,
  AlertTriangle,
  FileText,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { StatCard } from '../components/StatCard';
import { Card, CardHeader } from '../components/Card';
import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { apiRequest, ApiError } from '../core/api/client';
import { useAuth } from '../core/auth/AuthContext';

interface ActivityItem {
  id: string;
  timestamp: string;
  device: string;
  action: string;
  category: 'blocked' | 'warned' | 'allowed';
  details: string;
}

interface AgentItem {
  id: string;
  name: string;
  status: string;
  heartbeatStatus?: 'healthy' | 'degraded' | 'offline';
  agentVersion?: string;
  siteName?: string | null;
  policyInSync?: boolean | null;
  lastSeen: string | null;
}

interface DashboardStats {
  activeAgents: number;
  healthyAgents: number;
  degradedAgents: number;
  offlineAgents: number;
  policyViolations: number;
  blockedActions: number;
  totalMonitored: number;
  totalPolicies?: number;
  syncedPolicyDevices?: number;
  outOfSyncPolicyDevices?: number;
  telemetryEvents24h?: number;
  sitesCount?: number;
  groupsCount?: number;
}

interface DashboardPayload {
  stats: DashboardStats;
  agentVersions?: Record<string, number>;
  operationalWarnings?: string[];
  devices?: AgentItem[];
  recentActivity?: ActivityItem[];
}

function timeAgo(isoString: string): string {
  const diff = Math.max(0, Math.floor((Date.now() - new Date(isoString).getTime()) / 1000));
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function Dashboard() {
  const navigate = useNavigate();
  const { organizationId, refreshProfile, logout, user } = useAuth();

  const [data, setData] = useState<DashboardPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchDashboard = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      let resolvedOrgId = organizationId;
      if (!resolvedOrgId) {
        const profile = await refreshProfile();
        resolvedOrgId = profile?.organizationId ?? null;
      }

      if (!resolvedOrgId) {
        setData(null);
        setError('Could not resolve your organization. Please sign out and sign in again.');
        setLoading(false);
        return;
      }

      const payload = await apiRequest<DashboardPayload>(
        `/api/v1/organizations/${resolvedOrgId}/dashboard-stats`,
      );
      setData(payload);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await logout();
        navigate('/');
        return;
      }
      setData(null);
      setError(err instanceof ApiError ? err.message : 'Could not load dashboard data.');
    } finally {
      setLoading(false);
    }
  }, [organizationId, refreshProfile, logout, navigate]);

  useEffect(() => {
    // T0K-FE-016: Keep polling synchronized with current organizationId
    void fetchDashboard();
    const interval = setInterval(() => void fetchDashboard(), 30_000);
    return () => clearInterval(interval);
  }, [fetchDashboard]);

  const stats = data?.stats ?? null;
  const agents = data?.devices ?? [];
  const activity = data?.recentActivity ?? [];
  const warnings = data?.operationalWarnings ?? [];
  const versions = Object.entries(data?.agentVersions ?? {});

  return (
    <div className="flex-1 overflow-auto bg-dark-900">
      <div className="p-8">
        <div className="mb-8 flex items-start justify-between gap-4">
          <div>
            <h1 className="text-text-primary mb-2">Dashboard</h1>
            <p className="text-text-tertiary">
              Live control-plane telemetry, policy synchronization, and endpoint posture
              {user?.scopeSummary?.effectiveScopeLevel
                ? ` · Scope: ${user.scopeSummary.effectiveScopeLevel}`
                : ''}
            </p>
          </div>
          <button
            onClick={() => void fetchDashboard()}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-2 text-sm text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors disabled:opacity-50"
          >
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            Refresh
          </button>
        </div>

        {error && (
          <div
            role="alert"
            className="mb-6 p-4 bg-red-500/10 border border-red-500/20 rounded-xl flex items-center justify-between gap-3"
          >
            <div className="flex items-start gap-3">
              <AlertCircle size={20} className="text-red-400 mt-0.5 shrink-0" />
              <p className="text-red-300 text-sm font-medium">{error}</p>
            </div>
            <Button variant="secondary" size="sm" onClick={() => void fetchDashboard()}>
              Retry
            </Button>
          </div>
        )}

        {loading && !stats ? (
          <div className="flex items-center justify-center py-20" role="status" aria-live="polite">
            <Loader2 size={36} className="animate-spin text-indigo-500" />
          </div>
        ) : !stats ? (
          <Card>
            <div className="py-12 text-center">
              <p className="text-text-secondary mb-2">Dashboard data unavailable</p>
              <p className="text-text-tertiary text-sm">
                Metrics are not fabricated when the backend cannot be reached. Retry once the API is
                reachable.
              </p>
            </div>
          </Card>
        ) : (
          <>
            {warnings.length > 0 && (
              <div className="mb-6 p-4 bg-amber-500/10 border border-amber-500/20 rounded-xl space-y-1">
                <div className="flex items-center gap-2 text-amber-300 font-medium text-sm">
                  <AlertTriangle size={16} />
                  <span>Operational Warnings ({warnings.length})</span>
                </div>
                {warnings.map((w) => (
                  <p key={w} className="text-amber-200/90 text-xs pl-6">
                    • {w}
                  </p>
                ))}
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
              <StatCard
                title="Healthy Agents"
                value={String(stats.healthyAgents)}
                change={{
                  value: `${stats.degradedAgents} degraded · ${stats.offlineAgents} offline`,
                  trend: stats.degradedAgents > 0 || stats.offlineAgents > 0 ? 'down' : 'neutral',
                }}
                icon={<Shield size={24} />}
                variant="default"
              />
              <StatCard
                title="Total Enrolled"
                value={String(stats.totalMonitored)}
                change={{
                  value: `${stats.sitesCount ?? 0} sites · ${stats.groupsCount ?? 0} groups`,
                  trend: 'neutral',
                }}
                icon={<Activity size={24} />}
                variant="default"
              />
              <StatCard
                title="Policies & Sync"
                value={String(stats.totalPolicies ?? 0)}
                change={{
                  value: `${stats.syncedPolicyDevices ?? 0} synced · ${stats.outOfSyncPolicyDevices ?? 0} pending`,
                  trend: (stats.outOfSyncPolicyDevices ?? 0) > 0 ? 'down' : 'neutral',
                }}
                icon={<FileText size={24} />}
                variant="default"
              />
              <StatCard
                title="Telemetry (24h)"
                value={String(stats.telemetryEvents24h ?? 0)}
                change={{
                  value: `${stats.policyViolations} warn/crit · ${stats.blockedActions} revoked/failed`,
                  trend: stats.policyViolations > 0 ? 'down' : 'neutral',
                }}
                icon={<XCircle size={24} />}
                variant={stats.policyViolations > 0 ? 'warning' : 'default'}
              />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <Card className="lg:col-span-2" padding={false}>
                <div className="p-6 border-b border-dark-600">
                  <CardHeader
                    title="Recent Administrator & System Activity"
                    subtitle="Live PostgreSQL audit trail"
                    action={
                      <Button variant="ghost" size="sm" onClick={() => navigate('/reports')}>
                        View All
                      </Button>
                    }
                  />
                </div>
                <div className="divide-y divide-dark-600">
                  {activity.length === 0 ? (
                    <div className="p-10 text-center text-slate-500 text-sm">
                      No audit events recorded yet for this organization.
                    </div>
                  ) : (
                    activity.map((item) => (
                      <div
                        key={item.id}
                        className="p-4 hover:bg-dark-800 transition-all duration-200"
                      >
                        <div className="flex items-start justify-between mb-2">
                          <div className="flex items-center gap-2">
                            <Badge status={item.category}>{item.action}</Badge>
                            <span className="text-text-primary font-mono text-sm">
                              {item.device}
                            </span>
                          </div>
                          <div className="flex items-center gap-1 text-text-tertiary">
                            <Clock size={14} />
                            <small title={new Date(item.timestamp).toLocaleString()}>
                              {timeAgo(item.timestamp)}
                            </small>
                          </div>
                        </div>
                        <p className="text-text-secondary text-sm truncate">{item.details}</p>
                      </div>
                    ))
                  )}
                </div>
              </Card>

              <div className="space-y-6">
                <Card>
                  <CardHeader
                    title="Endpoint Health"
                    subtitle="Backend heartbeat classification (5m / 15m)"
                  />
                  <div className="space-y-3">
                    {agents.length === 0 ? (
                      <p className="text-slate-500 text-sm text-center py-6">
                        No devices enrolled in your authorized scope.
                      </p>
                    ) : (
                      agents.slice(0, 8).map((agent) => (
                        <div
                          key={agent.id}
                          role="button"
                          tabIndex={0}
                          onClick={() => navigate(`/agents/${agent.id}`)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              navigate(`/agents/${agent.id}`);
                            }
                          }}
                          className="flex items-center justify-between p-3 bg-dark-800 rounded-md transition-all duration-200 hover:bg-dark-700 cursor-pointer focus:outline-none focus:ring-2 focus:ring-indigo-500"
                        >
                          <div className="flex-1 min-w-0 pr-2">
                            <p className="text-text-primary font-mono text-sm truncate">
                              {agent.name || agent.id}
                            </p>
                            <p className="text-text-tertiary text-xs">
                              {agent.lastSeen ? timeAgo(agent.lastSeen) : 'Never seen'}
                              {agent.siteName ? ` · ${agent.siteName}` : ''}
                            </p>
                          </div>
                          <Badge
                            status={
                              agent.status === 'revoked'
                                ? 'revoked'
                                : (agent.heartbeatStatus ?? 'offline')
                            }
                          />
                        </div>
                      ))
                    )}
                  </div>
                  <div className="mt-4 pt-4 border-t border-dark-600">
                    <Button
                      variant="secondary"
                      size="sm"
                      className="w-full"
                      onClick={() => navigate('/devices')}
                    >
                      Manage Devices
                    </Button>
                  </div>
                </Card>

                <Card>
                  <CardHeader
                    title="Agent Version Distribution"
                    subtitle="Active enrolled endpoints"
                  />
                  {versions.length === 0 ? (
                    <p className="text-text-tertiary text-sm">No version data available.</p>
                  ) : (
                    <div className="space-y-2">
                      {versions.map(([ver, count]) => (
                        <div
                          key={ver}
                          className="flex items-center justify-between px-3 py-2 bg-dark-800 rounded text-sm"
                        >
                          <span className="font-mono text-text-primary">v{ver}</span>
                          <span className="text-text-secondary font-medium">{count} device(s)</span>
                        </div>
                      ))}
                    </div>
                  )}
                </Card>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
