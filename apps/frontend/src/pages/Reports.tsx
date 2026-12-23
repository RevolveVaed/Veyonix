import React, { useEffect, useState } from 'react';
import { Download, Calendar, Search, RefreshCw, AlertCircle, Loader2 } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { Card } from '../components/Card';
import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/Table';
import { apiRequest, ApiError, API_BASE_URL, getAccessToken } from '../core/api/client';
import { useAuth } from '../core/auth/AuthContext';

interface TelemetryEventRow {
  id: string;
  deviceId: string;
  deviceHostname: string;
  timestamp: string;
  eventType: string;
  action: string;
  target: string;
}

interface OrgEventsResponse {
  events: TelemetryEventRow[];
  summary: { total: number; blocked: number; warned: number; allowed: number };
  nextCursor: string | null;
}

interface AuditLogRow {
  id: string;
  action: string;
  severity: string;
  source: string;
  ipAddress: string | null;
  createdAt: string;
  details: unknown;
}

interface DeviceOption {
  id: string;
  hostname: string;
}

export function Reports() {
  const navigate = useNavigate();
  const { organizationId, refreshProfile, logout, hasPermission } = useAuth();

  const [activeTab, setActiveTab] = useState<'telemetry' | 'audit'>('telemetry');
  const [events, setEvents] = useState<TelemetryEventRow[]>([]);
  const [summary, setSummary] = useState<{
    total: number;
    blocked: number;
    warned: number;
    allowed: number;
  } | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogRow[]>([]);
  const [devices, setDevices] = useState<DeviceOption[]>([]);

  const [searchQuery, setSearchQuery] = useState('');
  const [filterDeviceId, setFilterDeviceId] = useState('');
  const [filterAction, setFilterAction] = useState('all');
  const [rangeDays, setRangeDays] = useState(7);

  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const canExport = hasPermission('privacy.export');

  const resolveOrgId = async (): Promise<string | null> => {
    if (organizationId) return organizationId;
    const profile = await refreshProfile();
    return profile?.organizationId ?? null;
  };

  const fetchReports = async (appendCursor?: string | null) => {
    setLoading(true);
    setError('');
    try {
      const orgId = await resolveOrgId();
      if (!orgId) {
        setError('Could not resolve your organization context.');
        setLoading(false);
        return;
      }

      const to = new Date();
      const from = new Date(to.getTime() - rangeDays * 86_400_000);
      const params = new URLSearchParams({
        from: from.toISOString(),
        to: to.toISOString(),
        limit: '50',
      });
      if (filterDeviceId) params.set('deviceId', filterDeviceId);
      if (filterAction !== 'all') params.set('action', filterAction);
      if (searchQuery.trim()) params.set('q', searchQuery.trim());
      if (appendCursor) params.set('cursor', appendCursor);

      const [evRes, devRows, auditRows] = await Promise.all([
        apiRequest<OrgEventsResponse>(
          `/api/v1/analytics/organizations/${orgId}/events?${params.toString()}`,
        ),
        apiRequest<DeviceOption[]>(`/api/v1/organizations/${orgId}/devices`).catch(() => []),
        apiRequest<AuditLogRow[]>(`/api/v1/organizations/${orgId}/audit-logs?limit=100`).catch(
          () => [],
        ),
      ]);

      setEvents((prev) =>
        appendCursor ? [...prev, ...(evRes.events ?? [])] : (evRes.events ?? []),
      );
      setSummary(evRes.summary ?? { total: 0, blocked: 0, warned: 0, allowed: 0 });
      setNextCursor(evRes.nextCursor ?? null);
      setDevices(Array.isArray(devRows) ? devRows : []);
      setAuditLogs(Array.isArray(auditRows) ? auditRows : []);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await logout();
        navigate('/');
        return;
      }
      if (!appendCursor) {
        setEvents([]);
        setSummary(null);
      }
      setError(err instanceof ApiError ? err.message : 'Failed to load telemetry & audit reports.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchReports(null);
  }, [rangeDays, filterDeviceId, filterAction]);

  const handleAuthorizedExport = async () => {
    setExporting(true);
    setError('');
    setNotice('');
    try {
      const orgId = await resolveOrgId();
      if (!orgId) throw new Error('No organization context');
      const to = new Date();
      const from = new Date(to.getTime() - rangeDays * 86_400_000);
      const created = await apiRequest<{ id: string; expiresAt: string }>(
        `/api/v1/organizations/${orgId}/privacy/exports`,
        {
          method: 'POST',
          body: {
            subjectType: filterDeviceId ? 'DEVICE' : 'ORGANIZATION',
            subjectId: filterDeviceId || orgId,
            categories: ['TELEMETRY_ACTIVITY', 'TELEMETRY_HOST_METRICS', 'DEVICE_COMMANDS'],
            fromDate: from.toISOString(),
            toDate: to.toISOString(),
          },
        },
      );

      // Authenticated artifact download (URL-sanitized JSON, 24h expiry, audit-logged)
      const token = getAccessToken();
      const res = await fetch(
        `${API_BASE_URL}/api/v1/organizations/${orgId}/privacy/exports/${created.id}/download`,
        {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
          credentials: 'include',
        },
      );
      if (!res.ok) {
        throw new Error(`Export download failed (${res.status})`);
      }
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `veyonix-export-${created.id}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.URL.revokeObjectURL(url);
      setNotice(
        `Privacy-audited export ${created.id} downloaded (URL query strings stripped; artifact expires ${new Date(created.expiresAt).toLocaleString()}).`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authorized export failed.');
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="flex-1 overflow-auto bg-dark-900">
      <div className="p-8">
        <div className="mb-8 flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-text-primary mb-2">Reports, Analytics & Audit Trail</h1>
            <p className="text-text-tertiary">
              Scope-filtered, URL-sanitized telemetry events and immutable PostgreSQL audit logs
            </p>
          </div>
          <div className="flex gap-2">
            <Button
              variant={activeTab === 'telemetry' ? 'primary' : 'secondary'}
              size="sm"
              onClick={() => setActiveTab('telemetry')}
            >
              Telemetry Events
            </Button>
            <Button
              variant={activeTab === 'audit' ? 'primary' : 'secondary'}
              size="sm"
              onClick={() => setActiveTab('audit')}
            >
              Admin Audit Logs ({auditLogs.length})
            </Button>
            <Button variant="secondary" size="sm" onClick={() => void fetchReports(null)}>
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
              Refresh
            </Button>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="mb-6 p-4 bg-red-500/10 border border-red-500/20 rounded-xl flex items-center gap-3"
          >
            <AlertCircle size={18} className="text-red-400 shrink-0" />
            <p className="text-red-300 text-sm">{error}</p>
          </div>
        )}

        {notice && (
          <div className="mb-6 p-4 bg-indigo-500/10 border border-indigo-500/20 rounded-xl text-indigo-300 text-sm">
            {notice}
          </div>
        )}

        {activeTab === 'telemetry' ? (
          <>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
              <Card>
                <p className="text-text-tertiary text-sm mb-1">Matched Events</p>
                <p className="text-text-primary text-2xl font-semibold">
                  {summary ? summary.total : '—'}
                </p>
              </Card>
              <Card className="bg-error-900/20 border-error-700/50">
                <p className="text-error-300 text-sm mb-1">Blocked</p>
                <p className="text-error-200 text-2xl font-semibold">
                  {summary ? summary.blocked : '—'}
                </p>
              </Card>
              <Card className="bg-warning-900/20 border-warning-700/50">
                <p className="text-warning-300 text-sm mb-1">Warned</p>
                <p className="text-warning-200 text-2xl font-semibold">
                  {summary ? summary.warned : '—'}
                </p>
              </Card>
              <Card className="bg-success-900/20 border-success-700/50">
                <p className="text-success-300 text-sm mb-1">Allowed</p>
                <p className="text-success-200 text-2xl font-semibold">
                  {summary ? summary.allowed : '—'}
                </p>
              </Card>
            </div>

            <Card className="mb-6">
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <div className="md:col-span-2">
                  <label className="block text-text-secondary text-xs font-medium mb-1">
                    Search
                  </label>
                  <div className="flex gap-2">
                    <div className="relative flex-1">
                      <Search
                        size={16}
                        className="absolute left-3 top-1/2 -translate-y-1/2 text-text-disabled"
                      />
                      <input
                        type="text"
                        placeholder="Search device hostname, sanitized target, event type..."
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') void fetchReports(null);
                        }}
                        className="w-full pl-9 pr-3 py-2 bg-dark-800 border border-dark-600 text-text-primary rounded-md text-sm"
                      />
                    </div>
                    <Button variant="secondary" size="sm" onClick={() => void fetchReports(null)}>
                      Filter
                    </Button>
                  </div>
                </div>
                <div>
                  <label className="block text-text-secondary text-xs font-medium mb-1">
                    Device
                  </label>
                  <select
                    value={filterDeviceId}
                    onChange={(e) => setFilterDeviceId(e.target.value)}
                    className="w-full px-3 py-2 bg-dark-800 border border-dark-600 text-text-primary rounded-md text-sm"
                  >
                    <option value="">All Accessible Devices</option>
                    {devices.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.hostname}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-text-secondary text-xs font-medium mb-1">
                    Action
                  </label>
                  <select
                    value={filterAction}
                    onChange={(e) => setFilterAction(e.target.value)}
                    className="w-full px-3 py-2 bg-dark-800 border border-dark-600 text-text-primary rounded-md text-sm"
                  >
                    <option value="all">All Actions</option>
                    <option value="BLOCK">BLOCK</option>
                    <option value="WARN">WARN</option>
                    <option value="ALLOW">ALLOW</option>
                  </select>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3 mt-4 pt-4 border-t border-dark-600 text-sm">
                <Calendar size={16} className="text-text-tertiary" />
                <span className="text-text-secondary">Time Range:</span>
                <select
                  value={rangeDays}
                  onChange={(e) => setRangeDays(Number(e.target.value))}
                  className="px-3 py-1 bg-dark-800 border border-dark-600 text-text-primary rounded-md text-sm"
                >
                  <option value={1}>Last 24 Hours</option>
                  <option value={7}>Last 7 Days</option>
                  <option value={30}>Last 30 Days</option>
                  <option value={90}>Last 90 Days (Max Export Window)</option>
                </select>
                <div className="ml-auto">
                  {canExport ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={exporting}
                      onClick={() => void handleAuthorizedExport()}
                    >
                      <Download size={14} />
                      {exporting ? 'Generating Audited Export...' : 'Audited Privacy Export (JSON)'}
                    </Button>
                  ) : (
                    <span className="text-xs text-text-disabled">
                      Export requires privacy.export permission
                    </span>
                  )}
                </div>
              </div>
            </Card>

            <Card padding={false}>
              {loading && events.length === 0 ? (
                <div className="p-12 flex justify-center" role="status">
                  <Loader2 size={28} className="animate-spin text-indigo-500" />
                </div>
              ) : events.length === 0 ? (
                <div className="p-12 text-center text-text-tertiary text-sm">
                  No telemetry activity events recorded in this time range.
                </div>
              ) : (
                <>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Timestamp</TableHead>
                        <TableHead>Device</TableHead>
                        <TableHead>Event Type</TableHead>
                        <TableHead>Action</TableHead>
                        <TableHead>Sanitized Target</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {events.map((ev) => (
                        <TableRow key={ev.id}>
                          <TableCell className="text-text-tertiary font-mono text-xs">
                            {new Date(ev.timestamp).toLocaleString()}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-text-primary">
                            {ev.deviceHostname}
                          </TableCell>
                          <TableCell className="text-xs text-text-secondary">
                            {ev.eventType}
                          </TableCell>
                          <TableCell>
                            <Badge
                              status={
                                ev.action === 'BLOCK'
                                  ? 'blocked'
                                  : ev.action === 'WARN'
                                    ? 'warned'
                                    : 'allowed'
                              }
                            >
                              {ev.action}
                            </Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs text-text-secondary break-all">
                            {ev.target || '(none)'}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                  {nextCursor && (
                    <div className="p-4 border-t border-dark-600 text-center">
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={loading}
                        onClick={() => void fetchReports(nextCursor)}
                      >
                        Load Older Events
                      </Button>
                    </div>
                  )}
                </>
              )}
            </Card>
          </>
        ) : (
          <Card padding={false}>
            {auditLogs.length === 0 ? (
              <div className="p-12 text-center text-text-tertiary text-sm">
                No organization audit logs visible (requires audit.read permission).
              </div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Timestamp</TableHead>
                    <TableHead>Action</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Source / IP</TableHead>
                    <TableHead>Details</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {auditLogs.map((log) => (
                    <TableRow key={log.id}>
                      <TableCell className="font-mono text-xs text-text-tertiary">
                        {new Date(log.createdAt).toLocaleString()}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-text-primary">
                        {log.action}
                      </TableCell>
                      <TableCell>
                        <Badge
                          status={
                            log.severity === 'CRITICAL'
                              ? 'blocked'
                              : log.severity === 'WARNING'
                                ? 'warned'
                                : 'allowed'
                          }
                        >
                          {log.severity}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-text-tertiary">
                        {log.source} · {log.ipAddress || 'system'}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-text-secondary max-w-md truncate">
                        {JSON.stringify(log.details ?? {})}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </Card>
        )}
      </div>
    </div>
  );
}
