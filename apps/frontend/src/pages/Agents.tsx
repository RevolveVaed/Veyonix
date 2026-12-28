import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, RefreshCw, AlertCircle, Loader2, ShieldCheck } from 'lucide-react';
import { Card } from '../components/Card';
import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/Table';
import { apiRequest, ApiError } from '../core/api/client';
import { useAuth } from '../core/auth/AuthContext';

interface LiveAgentDevice {
  id: string;
  hostname: string;
  os: string;
  osVersion: string | null;
  architecture: string;
  agentVersion: string;
  status: string;
  heartbeatStatus: 'healthy' | 'degraded' | 'offline';
  keyFingerprint: string | null;
  lastPolicyHash: string | null;
  siteName?: string | null;
  groups?: Array<{ id: string; name: string }>;
  lastSeenAt: string;
}

interface PaginatedDevicesResponse {
  devices: LiveAgentDevice[];
  pagination: { page: number; limit: number; total: number; totalPages: number };
}

export function Agents() {
  const navigate = useNavigate();
  const { organizationId, refreshProfile, logout } = useAuth();

  const [agents, setAgents] = useState<LiveAgentDevice[]>([]);
  const [pagination, setPagination] = useState({ page: 1, limit: 25, total: 0, totalPages: 1 });
  const [searchQuery, setSearchQuery] = useState('');
  const [heartbeatFilter, setHeartbeatFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchAgents = async (page = pagination.page) => {
    setLoading(true);
    setError('');
    try {
      let orgId = organizationId;
      if (!orgId) {
        const profile = await refreshProfile();
        orgId = profile?.organizationId ?? null;
      }
      if (!orgId) {
        setAgents([]);
        setError('Could not resolve your organization context.');
        setLoading(false);
        return;
      }

      const params = new URLSearchParams({
        paginated: 'true',
        page: String(page),
        limit: String(pagination.limit),
      });
      if (searchQuery.trim()) params.set('q', searchQuery.trim());
      if (heartbeatFilter) params.set('heartbeatStatus', heartbeatFilter);

      const res = await apiRequest<PaginatedDevicesResponse>(
        `/api/v1/organizations/${orgId}/devices?${params.toString()}`,
      );
      setAgents(Array.isArray(res?.devices) ? res.devices : []);
      if (res?.pagination) setPagination(res.pagination);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await logout();
        navigate('/');
        return;
      }
      setAgents([]);
      setError(err instanceof ApiError ? err.message : 'Failed to load enrolled agents.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchAgents(1);
  }, [heartbeatFilter]);

  return (
    <div className="flex-1 overflow-auto bg-dark-900">
      <div className="p-8">
        <div className="mb-8 flex items-start justify-between gap-4">
          <div>
            <h1 className="text-text-primary mb-2">Agent Monitoring</h1>
            <p className="text-text-tertiary">
              Live Ed25519-authenticated endpoint agents, heartbeat posture, and policy sync state
            </p>
          </div>
          <Button variant="secondary" size="sm" onClick={() => void fetchAgents(pagination.page)}>
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            Refresh
          </Button>
        </div>

        <Card className="mb-6">
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-4">
            <div className="flex-1 relative">
              <Search
                size={18}
                className="absolute left-3 top-1/2 -translate-y-1/2 text-text-disabled"
              />
              <input
                type="text"
                placeholder="Search by hostname, OS, or agent version..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void fetchAgents(1);
                }}
                className="w-full pl-10 pr-4 py-2 bg-dark-800 border border-dark-600 text-text-primary rounded-md focus:outline-none focus:ring-2 focus:ring-primary-500 placeholder-text-disabled"
              />
            </div>
            <select
              aria-label="Filter agents by heartbeat"
              value={heartbeatFilter}
              onChange={(e) => setHeartbeatFilter(e.target.value)}
              className="px-3 py-2 bg-dark-800 border border-dark-600 text-text-primary rounded-md text-sm"
            >
              <option value="">All Heartbeats</option>
              <option value="healthy">Healthy (≤5m)</option>
              <option value="degraded">Degraded (5–15m)</option>
              <option value="offline">Offline (&gt;15m)</option>
            </select>
            <Button variant="secondary" size="md" onClick={() => void fetchAgents(1)}>
              Search
            </Button>
          </div>
        </Card>

        {error && (
          <div
            role="alert"
            className="mb-6 p-4 bg-red-500/10 border border-red-500/20 rounded-xl flex items-center justify-between gap-3"
          >
            <div className="flex items-center gap-3">
              <AlertCircle size={18} className="text-red-400 shrink-0" />
              <p className="text-red-300 text-sm">{error}</p>
            </div>
            <Button variant="secondary" size="sm" onClick={() => void fetchAgents(pagination.page)}>
              Retry
            </Button>
          </div>
        )}

        <Card padding={false}>
          {loading ? (
            <div className="p-12 flex items-center justify-center" role="status">
              <Loader2 size={28} className="animate-spin text-indigo-500" />
            </div>
          ) : agents.length === 0 ? (
            <div className="p-12 text-center">
              <ShieldCheck size={32} className="mx-auto text-slate-500 mb-3" />
              <h3 className="text-text-primary mb-1">No enrolled agents found</h3>
              <p className="text-text-tertiary text-sm">
                Enroll a Windows endpoint from the Devices page to begin monitoring.
              </p>
            </div>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Hostname</TableHead>
                    <TableHead>Operating System</TableHead>
                    <TableHead>Agent Version</TableHead>
                    <TableHead>Heartbeat</TableHead>
                    <TableHead>Lifecycle</TableHead>
                    <TableHead>Ed25519 Key</TableHead>
                    <TableHead>Last Seen</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {agents.map((agent) => (
                    <TableRow
                      key={agent.id}
                      onClick={() => navigate(`/agents/${agent.id}`)}
                      className="cursor-pointer"
                    >
                      <TableCell>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            navigate(`/agents/${agent.id}`);
                          }}
                          className="text-left hover:underline focus:outline-none focus:ring-2 focus:ring-indigo-500 rounded"
                        >
                          <span className="font-mono text-text-primary">{agent.hostname}</span>
                          {agent.siteName && (
                            <p className="text-text-tertiary text-xs">{agent.siteName}</p>
                          )}
                        </button>
                      </TableCell>
                      <TableCell>
                        <div>
                          <p className="text-text-primary">{agent.os}</p>
                          <p className="text-text-tertiary text-xs">
                            {agent.osVersion || agent.architecture}
                          </p>
                        </div>
                      </TableCell>
                      <TableCell>
                        <span className="font-mono text-xs text-text-secondary">
                          v{agent.agentVersion}
                        </span>
                      </TableCell>
                      <TableCell>
                        <Badge status={agent.heartbeatStatus} />
                      </TableCell>
                      <TableCell>
                        <Badge
                          status={
                            agent.status === 'REVOKED'
                              ? 'revoked'
                              : agent.status === 'ACTIVE'
                                ? 'active'
                                : 'inactive'
                          }
                        />
                      </TableCell>
                      <TableCell>
                        <span className="font-mono text-xs text-text-tertiary">
                          {agent.keyFingerprint
                            ? `${agent.keyFingerprint.slice(0, 12)}…`
                            : 'Pending enrollment'}
                        </span>
                      </TableCell>
                      <TableCell className="text-text-tertiary text-xs">
                        {new Date(agent.lastSeenAt).toLocaleString()}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>

              <div className="flex items-center justify-between px-6 py-3 border-t border-dark-600 text-xs text-text-tertiary">
                <span>
                  Page {pagination.page} of {pagination.totalPages} ({pagination.total} agents)
                </span>
                <div className="flex gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={pagination.page <= 1}
                    onClick={() => void fetchAgents(pagination.page - 1)}
                  >
                    Previous
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={pagination.page >= pagination.totalPages}
                    onClick={() => void fetchAgents(pagination.page + 1)}
                  >
                    Next
                  </Button>
                </div>
              </div>
            </>
          )}
        </Card>
      </div>
    </div>
  );
}
