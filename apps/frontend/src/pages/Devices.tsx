import React, { useEffect, useState } from 'react';
import {
  Monitor,
  Key,
  AlertCircle,
  Loader2,
  RefreshCw,
  Ban,
  Search,
  ExternalLink,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { apiRequest, ApiError } from '../core/api/client';
import { useAuth } from '../core/auth/AuthContext';

interface Device {
  id: string;
  hostname: string;
  os: string;
  osVersion?: string | null;
  architecture?: string;
  agentVersion?: string;
  siteId?: string | null;
  siteName?: string | null;
  groups?: Array<{ id: string; name: string }>;
  status: string;
  heartbeatStatus: 'healthy' | 'degraded' | 'offline';
  lastPolicyHash?: string | null;
  lastSeenAt: string;
}

interface SiteOption {
  id: string;
  name: string;
}

interface GroupOption {
  id: string;
  name: string;
  siteId?: string | null;
}

interface PaginatedDevicesResponse {
  devices: Device[];
  pagination: { page: number; limit: number; total: number; totalPages: number };
}

export function Devices() {
  const navigate = useNavigate();
  const { organizationId, refreshProfile, logout, hasPermission } = useAuth();
  const [devices, setDevices] = useState<Device[]>([]);
  const [sites, setSites] = useState<SiteOption[]>([]);
  const [groups, setGroups] = useState<GroupOption[]>([]);
  const [pagination, setPagination] = useState({ page: 1, limit: 25, total: 0, totalPages: 1 });

  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [heartbeatFilter, setHeartbeatFilter] = useState('');
  const [siteFilter, setSiteFilter] = useState('');
  const [tokenSiteId, setTokenSiteId] = useState('');
  const [tokenGroupId, setTokenGroupId] = useState('');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [enrollmentToken, setEnrollmentToken] = useState('');
  const [generatingToken, setGeneratingToken] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const canManageDevices = hasPermission('devices.manage');

  const resolveOrgId = async (): Promise<string | null> => {
    if (organizationId) return organizationId;
    const profile = await refreshProfile();
    return profile?.organizationId ?? null;
  };

  const fetchDevices = async (targetPage = pagination.page) => {
    setLoading(true);
    setError('');
    try {
      const orgId = await resolveOrgId();
      if (!orgId) {
        setError('Could not resolve organization. Please sign out and sign in again.');
        setLoading(false);
        return;
      }

      const params = new URLSearchParams({
        paginated: 'true',
        page: String(targetPage),
        limit: String(pagination.limit),
      });
      if (searchQuery.trim()) params.set('q', searchQuery.trim());
      if (statusFilter) params.set('status', statusFilter);
      if (heartbeatFilter) params.set('heartbeatStatus', heartbeatFilter);
      if (siteFilter) params.set('siteId', siteFilter);

      const [res, siteRows, groupRows] = await Promise.all([
        apiRequest<PaginatedDevicesResponse>(
          `/api/v1/organizations/${orgId}/devices?${params.toString()}`,
        ),
        apiRequest<SiteOption[]>(`/api/v1/organizations/${orgId}/sites`).catch(() => []),
        apiRequest<GroupOption[]>(`/api/v1/organizations/${orgId}/groups`).catch(() => []),
      ]);

      setDevices(Array.isArray(res?.devices) ? res.devices : []);
      if (res?.pagination) setPagination(res.pagination);
      setSites(Array.isArray(siteRows) ? siteRows : []);
      setGroups(Array.isArray(groupRows) ? groupRows : []);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await logout();
        navigate('/');
        return;
      }
      setDevices([]);
      setError(err instanceof ApiError ? err.message : 'Could not load devices.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchDevices(1);
  }, [statusFilter, heartbeatFilter, siteFilter]);

  const generateEnrollmentToken = async () => {
    setGeneratingToken(true);
    setError('');
    setEnrollmentToken('');

    try {
      const orgId = await resolveOrgId();
      if (!orgId) throw new Error('No organization ID');

      const res = await apiRequest<{ token: string }>(
        `/api/v1/organizations/${orgId}/devices/tokens`,
        {
          method: 'POST',
          body: {
            maxUses: 1,
            expiresInDays: 1,
            ...(tokenSiteId ? { siteId: tokenSiteId } : {}),
            ...(tokenGroupId ? { groupId: tokenGroupId } : {}),
          },
        },
      );
      setEnrollmentToken(res.token ?? '');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not generate enrollment token.');
    } finally {
      setGeneratingToken(false);
    }
  };

  const revokeDevice = async (deviceId: string) => {
    if (
      typeof window !== 'undefined' &&
      !window.confirm(
        'Revoke this device? Its active agent session and credentials will be invalidated.',
      )
    ) {
      return;
    }
    setRevokingId(deviceId);
    setError('');
    try {
      const orgId = await resolveOrgId();
      if (!orgId) throw new Error('No organization ID');
      await apiRequest(`/api/v1/organizations/${orgId}/devices/${deviceId}/revoke`, {
        method: 'POST',
      });
      await fetchDevices(pagination.page);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not revoke device.');
    } finally {
      setRevokingId(null);
    }
  };

  const copyToken = async () => {
    try {
      if (!navigator.clipboard) {
        throw new Error('Clipboard API unavailable in this context');
      }
      await navigator.clipboard.writeText(enrollmentToken);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setError('Could not copy automatically — please copy the enrollment token manually.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Devices</h1>
          <p className="text-slate-400 mt-1">
            Scoped endpoint inventory, enrollment tokens, hierarchy assignment, and revocation
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={() => void fetchDevices(pagination.page)}
            disabled={loading}
            className="inline-flex items-center gap-2 bg-slate-800 hover:bg-slate-700 text-slate-300 font-medium py-2 px-4 rounded-lg transition-all duration-200 disabled:opacity-50"
          >
            <RefreshCw size={16} className={loading ? 'animate-spin' : ''} />
            Refresh
          </button>
          {canManageDevices && (
            <button
              onClick={() => void generateEnrollmentToken()}
              disabled={generatingToken}
              className="inline-flex items-center gap-2 bg-indigo-500 hover:bg-indigo-600 text-white font-medium py-2 px-4 rounded-lg transition-all duration-200 disabled:opacity-50"
            >
              {generatingToken ? <Loader2 size={18} className="animate-spin" /> : <Key size={18} />}
              Generate Enrollment Token
            </button>
          )}
        </div>
      </div>

      {/* Filters & Optional Token Target */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-3 bg-slate-900 border border-slate-800 rounded-xl p-4">
        <div className="md:col-span-2 relative flex gap-2">
          <div className="relative flex-1">
            <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              placeholder="Search hostname, OS, serial, version..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void fetchDevices(1);
              }}
              className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-slate-200"
            />
          </div>
          <button
            onClick={() => void fetchDevices(1)}
            className="px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm rounded-lg"
          >
            Search
          </button>
        </div>

        <select
          aria-label="Filter by status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-slate-200"
        >
          <option value="">All Statuses</option>
          <option value="ACTIVE">Active</option>
          <option value="PENDING">Pending</option>
          <option value="REVOKED">Revoked</option>
          <option value="SUSPENDED">Suspended</option>
        </select>

        <select
          aria-label="Filter by heartbeat"
          value={heartbeatFilter}
          onChange={(e) => setHeartbeatFilter(e.target.value)}
          className="px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-slate-200"
        >
          <option value="">All Heartbeats</option>
          <option value="healthy">Healthy (≤5m)</option>
          <option value="degraded">Degraded (5–15m)</option>
          <option value="offline">Offline (&gt;15m)</option>
        </select>

        <select
          aria-label="Filter by site"
          value={siteFilter}
          onChange={(e) => setSiteFilter(e.target.value)}
          className="px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-slate-200"
        >
          <option value="">All Sites</option>
          {sites.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </select>

        {canManageDevices && (sites.length > 0 || groups.length > 0) && (
          <div className="md:col-span-5 flex flex-wrap items-center gap-3 pt-2 border-t border-slate-800 text-xs text-slate-400">
            <span>Optional enrollment token target:</span>
            <select
              value={tokenSiteId}
              onChange={(e) => setTokenSiteId(e.target.value)}
              className="px-2 py-1 bg-slate-950 border border-slate-700 rounded text-slate-200"
            >
              <option value="">Org default (no Site)</option>
              {sites.map((s) => (
                <option key={s.id} value={s.id}>
                  Site: {s.name}
                </option>
              ))}
            </select>
            <select
              value={tokenGroupId}
              onChange={(e) => setTokenGroupId(e.target.value)}
              className="px-2 py-1 bg-slate-950 border border-slate-700 rounded text-slate-200"
            >
              <option value="">No Group</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  Group: {g.name}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {error && (
        <div
          role="alert"
          className="p-4 bg-red-500/10 border border-red-500/20 rounded-xl flex items-start gap-3"
        >
          <AlertCircle size={20} className="text-red-400 mt-0.5 shrink-0" />
          <p className="text-red-300 font-medium text-sm">{error}</p>
        </div>
      )}

      {enrollmentToken && (
        <div className="p-6 bg-indigo-500/10 border border-indigo-500/20 rounded-xl">
          <h3 className="text-indigo-400 font-semibold mb-2">New Single-Use Enrollment Token</h3>
          <p className="text-slate-300 mb-4 text-sm">
            Displayed once (SHA-256 hash stored server-side). Expires in 24 hours.
          </p>
          <div className="flex items-center gap-4">
            <code className="px-4 py-3 bg-slate-950 border border-slate-800 rounded-lg text-indigo-300 font-mono text-sm flex-1 overflow-x-auto break-all">
              {enrollmentToken}
            </code>
            <button
              type="button"
              onClick={() => void copyToken()}
              className="px-4 py-3 bg-slate-800 hover:bg-slate-700 text-white rounded-lg transition-colors font-medium whitespace-nowrap"
            >
              {copied ? 'Copied!' : 'Copy'}
            </button>
          </div>
        </div>
      )}

      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        {loading ? (
          <div className="p-12 flex justify-center items-center" role="status">
            <Loader2 size={32} className="animate-spin text-indigo-500" />
          </div>
        ) : devices.length === 0 ? (
          <div className="p-12 text-center">
            <div className="inline-flex items-center justify-center w-16 h-16 bg-slate-800 rounded-full mb-4">
              <Monitor size={32} className="text-slate-500" />
            </div>
            <h3 className="text-lg font-medium text-white mb-2">No matching devices</h3>
            <p className="text-slate-400 max-w-sm mx-auto text-sm">
              Generate an enrollment token or adjust your search/scope filters to view enrolled
              endpoints.
            </p>
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-950/50 border-b border-slate-800 text-slate-400 text-sm">
                    <th className="px-6 py-4 font-medium">Hostname</th>
                    <th className="px-6 py-4 font-medium">Site / Groups</th>
                    <th className="px-6 py-4 font-medium">Platform & Version</th>
                    <th className="px-6 py-4 font-medium">Status</th>
                    <th className="px-6 py-4 font-medium">Heartbeat</th>
                    <th className="px-6 py-4 font-medium">Last Seen</th>
                    <th className="px-6 py-4 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {devices.map((device) => {
                    const hb = device.heartbeatStatus ?? 'offline';
                    const isRevoked = device.status?.toUpperCase() === 'REVOKED';
                    const hbClass =
                      hb === 'healthy'
                        ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                        : hb === 'degraded'
                          ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                          : 'bg-slate-500/10 text-slate-400 border border-slate-500/20';
                    return (
                      <tr key={device.id} className="hover:bg-slate-800/50 transition-colors">
                        <td className="px-6 py-4">
                          <button
                            onClick={() => navigate(`/agents/${device.id}`)}
                            className="flex items-center gap-2 text-left hover:text-indigo-300"
                          >
                            <Monitor size={16} className="text-slate-500 shrink-0" />
                            <span className="font-medium text-slate-200 font-mono text-sm">
                              {device.hostname}
                            </span>
                            <ExternalLink size={12} className="text-slate-500" />
                          </button>
                        </td>
                        <td className="px-6 py-4 text-slate-400 text-xs">
                          <div>{device.siteName || 'Unassigned Site'}</div>
                          {device.groups && device.groups.length > 0 && (
                            <div className="text-slate-500 mt-0.5">
                              {device.groups.map((g) => g.name).join(', ')}
                            </div>
                          )}
                        </td>
                        <td className="px-6 py-4 text-slate-400 text-sm">
                          <div>
                            {device.os} {device.osVersion ?? ''}
                          </div>
                          <div className="text-xs text-slate-500 font-mono">
                            v{device.agentVersion || 'unknown'} · {device.architecture || 'x64'}
                          </div>
                        </td>
                        <td className="px-6 py-4">
                          <span
                            className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${
                              isRevoked
                                ? 'bg-red-500/10 text-red-400 border border-red-500/20'
                                : 'bg-slate-500/10 text-slate-300 border border-slate-500/20'
                            }`}
                          >
                            {device.status.toLowerCase()}
                          </span>
                        </td>
                        <td className="px-6 py-4">
                          <span
                            className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium ${hbClass}`}
                          >
                            {hb}
                          </span>
                        </td>
                        <td className="px-6 py-4 text-slate-400 text-xs">
                          {device.lastSeenAt
                            ? new Date(device.lastSeenAt).toLocaleString()
                            : 'Never'}
                        </td>
                        <td className="px-6 py-4 text-right space-x-2">
                          <button
                            onClick={() => navigate(`/agents/${device.id}`)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-md"
                          >
                            Inspect
                          </button>
                          {canManageDevices && !isRevoked && (
                            <button
                              onClick={() => void revokeDevice(device.id)}
                              disabled={revokingId === device.id}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-red-300 bg-red-500/10 hover:bg-red-500/20 border border-red-500/20 rounded-md transition-colors disabled:opacity-50"
                            >
                              <Ban size={12} />
                              {revokingId === device.id ? 'Revoking...' : 'Revoke'}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="flex items-center justify-between px-6 py-3 border-t border-slate-800 text-xs text-slate-400">
              <span>
                Showing page {pagination.page} of {pagination.totalPages} ({pagination.total} total)
              </span>
              <div className="flex gap-2">
                <button
                  disabled={pagination.page <= 1}
                  onClick={() => void fetchDevices(pagination.page - 1)}
                  className="px-3 py-1 bg-slate-800 hover:bg-slate-700 rounded disabled:opacity-40"
                >
                  Previous
                </button>
                <button
                  disabled={pagination.page >= pagination.totalPages}
                  onClick={() => void fetchDevices(pagination.page + 1)}
                  className="px-3 py-1 bg-slate-800 hover:bg-slate-700 rounded disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
