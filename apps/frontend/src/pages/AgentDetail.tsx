import React, { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  Monitor,
  Cpu,
  HardDrive,
  Shield,
  Clock,
  Terminal,
  RefreshCw,
  AlertCircle,
  Loader2,
  Ban,
} from 'lucide-react';
import { Card, CardHeader } from '../components/Card';
import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { apiRequest, ApiError } from '../core/api/client';
import { useAuth } from '../core/auth/AuthContext';

interface CommandCapability {
  command: string;
  backendEnumSupported: boolean;
  classification:
    | 'SUPPORTED'
    | 'PARTIALLY_SUPPORTED'
    | 'UNSUPPORTED'
    | 'UNSAFE_TO_ENABLE'
    | 'BLOCKED_BY_PLATFORM';
  intendedBehavior: string;
  limitationNote: string;
}

interface DeviceDetailPayload {
  device: {
    id: string;
    hostname: string;
    serialNumber: string | null;
    os: string;
    osVersion: string | null;
    architecture: string;
    status: string;
    heartbeatStatus: 'healthy' | 'degraded' | 'offline';
    agentVersion: string;
    keyFingerprint: string | null;
    lastPolicyHash: string | null;
    siteId: string | null;
    siteName?: string | null;
    groups?: Array<{ id: string; name: string }>;
    latestMetrics: {
      cpuPercent?: number;
      memoryUsedMb?: number;
      memoryTotalMb?: number;
      diskFreeGb?: number;
      uptimeSecs?: number;
    } | null;
    lastSeenAt: string;
  };
  connectedOverWs: boolean;
  compiledPolicy: {
    id: string;
    version: number;
    policyHash: string;
    compiledAt: string;
    inSyncWithAgent: boolean;
  } | null;
  recentCommands: Array<{
    id: string;
    type: string;
    status: string;
    errorCode: string | null;
    errorMessage: string | null;
    resultPayload: unknown;
    createdAt: string;
    completedAt: string | null;
  }>;
  recentActivity: Array<{
    id: string;
    timestamp: string;
    eventType: string;
    action: string;
    target: string | null;
  }>;
  capabilities: CommandCapability[];
}

interface SiteRow {
  id: string;
  name: string;
}

interface GroupRow {
  id: string;
  name: string;
}

const HIGH_IMPACT_COMMANDS = new Set([
  'LOCK_DEVICE',
  'RESTART_AGENT',
  'UNENROLL_DEVICE',
  'UPDATE_AGENT',
  'WIPE_DEVICE',
  'REBOOT_DEVICE',
]);

export function AgentDetail() {
  const navigate = useNavigate();
  const { id } = useParams();
  const { organizationId, refreshProfile, logout, hasPermission } = useAuth();

  const [detail, setDetail] = useState<DeviceDetailPayload | null>(null);
  const [sites, setSites] = useState<SiteRow[]>([]);
  const [groups, setGroups] = useState<GroupRow[]>([]);
  const [selectedSiteId, setSelectedSiteId] = useState<string>('');
  const [selectedGroupIds, setSelectedGroupIds] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [actionNotice, setActionNotice] = useState('');
  const [issuingCommand, setIssuingCommand] = useState<string | null>(null);
  const [savingHierarchy, setSavingHierarchy] = useState(false);
  const [revoking, setRevoking] = useState(false);

  const canManage = hasPermission('devices.manage');
  const canExecuteCommands = hasPermission('commands.execute') || canManage;

  // T0K-FE-004: High-impact C2 commands require devices.manage (matching backend DeviceCommandController)
  const canRunCommand = (command: string): boolean => {
    if (HIGH_IMPACT_COMMANDS.has(command)) {
      return canManage;
    }
    return canExecuteCommands;
  };

  const resolveOrgId = async (): Promise<string | null> => {
    if (organizationId) return organizationId;
    const profile = await refreshProfile();
    return profile?.organizationId ?? null;
  };

  const fetchDetail = async () => {
    if (!id) return;
    setLoading(true);
    setError('');
    try {
      const orgId = await resolveOrgId();
      if (!orgId) {
        setError('Could not resolve your organization context.');
        setLoading(false);
        return;
      }

      const [res, siteRows, groupRows] = await Promise.all([
        apiRequest<DeviceDetailPayload>(`/api/v1/organizations/${orgId}/devices/${id}`),
        apiRequest<SiteRow[]>(`/api/v1/organizations/${orgId}/sites`).catch(() => []),
        apiRequest<GroupRow[]>(`/api/v1/organizations/${orgId}/groups`).catch(() => []),
      ]);
      setDetail(res);
      setSites(Array.isArray(siteRows) ? siteRows : []);
      setGroups(Array.isArray(groupRows) ? groupRows : []);
      setSelectedSiteId(res.device.siteId ?? '');
      setSelectedGroupIds((res.device.groups ?? []).map((g) => g.id));
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await logout();
        navigate('/');
        return;
      }
      setDetail(null);
      setError(err instanceof ApiError ? err.message : 'Failed to load device details.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchDetail();
  }, [id]);

  const handleIssueCommand = async (commandType: string) => {
    if (!id) return;
    setIssuingCommand(commandType);
    setError('');
    setActionNotice('');
    try {
      const orgId = await resolveOrgId();
      if (!orgId) throw new Error('No organization context');
      await apiRequest(`/api/v1/organizations/${orgId}/devices/${id}/commands`, {
        method: 'POST',
        body: { type: commandType, payload: {} },
      });
      setActionNotice(`Queued command ${commandType}. Awaiting agent acknowledgement and result.`);
      await fetchDetail();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : `Failed to issue command ${commandType}.`);
    } finally {
      setIssuingCommand(null);
    }
  };

  const handleSaveHierarchy = async () => {
    if (!id || !detail) return;
    setSavingHierarchy(true);
    setError('');
    setActionNotice('');
    try {
      const orgId = await resolveOrgId();
      if (!orgId) throw new Error('No organization context');
      // T0K-FE-006: Only send `siteId` when actually changed so group-scoped admins aren't 403'd
      const currentSiteId = detail.device.siteId ?? '';
      const payload: { siteId?: string | null; groupIds: string[] } = {
        groupIds: selectedGroupIds,
      };
      if (selectedSiteId !== currentSiteId) {
        payload.siteId = selectedSiteId || null;
      }
      await apiRequest(`/api/v1/organizations/${orgId}/devices/${id}/hierarchy`, {
        method: 'PATCH',
        body: payload,
      });
      setActionNotice('Updated device Site and Group hierarchy.');
      await fetchDetail();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update device hierarchy.');
    } finally {
      setSavingHierarchy(false);
    }
  };

  const handleRevoke = async () => {
    if (!id || revoking) return;
    if (
      typeof window !== 'undefined' &&
      !window.confirm(
        'Revoke this device identity? Its Ed25519 credentials and active WebSocket session will be terminated immediately.',
      )
    ) {
      return;
    }
    setRevoking(true);
    setError('');
    setActionNotice('');
    try {
      const orgId = await resolveOrgId();
      if (!orgId) throw new Error('No organization context');
      await apiRequest(`/api/v1/organizations/${orgId}/devices/${id}/revoke`, { method: 'POST' });
      setActionNotice('Device revoked and active WebSocket session terminated.');
      await fetchDetail();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to revoke device.');
    } finally {
      setRevoking(false);
    }
  };

  const toggleGroup = (gid: string) => {
    setSelectedGroupIds((prev) =>
      prev.includes(gid) ? prev.filter((item) => item !== gid) : [...prev, gid],
    );
  };

  return (
    <div className="flex-1 overflow-auto bg-dark-900">
      <div className="p-8">
        <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
          <div>
            <button
              onClick={() => navigate('/agents')}
              className="flex items-center gap-2 text-text-tertiary hover:text-text-secondary mb-3 transition-colors"
            >
              <ArrowLeft size={18} />
              <span>Back to Agents</span>
            </button>
            <h1 className="text-text-primary mb-1">
              {detail ? detail.device.hostname : `Agent Detail: ${id ?? ''}`}
            </h1>
            <p className="text-text-tertiary text-sm font-mono">{id}</p>
          </div>
          <div className="flex gap-2">
            <Button variant="secondary" size="sm" onClick={() => void fetchDetail()}>
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
              Refresh
            </Button>
            {canManage && detail && detail.device.status !== 'REVOKED' && (
              <Button
                variant="danger"
                size="sm"
                disabled={revoking}
                onClick={() => void handleRevoke()}
              >
                <Ban size={14} />
                {revoking ? 'Revoking...' : 'Revoke Device'}
              </Button>
            )}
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

        {actionNotice && (
          <div className="mb-6 p-4 bg-indigo-500/10 border border-indigo-500/20 rounded-xl text-indigo-300 text-sm">
            {actionNotice}
          </div>
        )}

        {loading && !detail ? (
          <div className="py-20 flex justify-center" role="status">
            <Loader2 size={32} className="animate-spin text-indigo-500" />
          </div>
        ) : !detail ? (
          <Card>
            <div className="py-10 text-center text-text-tertiary text-sm">
              Device record could not be loaded. Verify the device ID and your scope permissions.
            </div>
          </Card>
        ) : (
          <>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-6">
              <Card>
                <div className="flex items-start gap-4">
                  <div className="p-3 bg-primary-900/30 rounded-lg">
                    <Monitor size={22} className="text-primary-400" />
                  </div>
                  <div>
                    <p className="text-text-tertiary text-xs mb-1">Operating System</p>
                    <p className="text-text-primary font-medium">{detail.device.os}</p>
                    <p className="text-text-tertiary text-xs">
                      {detail.device.osVersion || 'Version unreported'} ·{' '}
                      {detail.device.architecture}
                    </p>
                  </div>
                </div>
              </Card>

              <Card>
                <div className="flex items-start gap-4">
                  <div className="p-3 bg-success-900/30 rounded-lg">
                    <Cpu size={22} className="text-success-400" />
                  </div>
                  <div>
                    <p className="text-text-tertiary text-xs mb-1">Latest Host Metrics</p>
                    {detail.device.latestMetrics ? (
                      <>
                        <p className="text-text-primary text-sm">
                          CPU: {detail.device.latestMetrics.cpuPercent ?? 'n/a'}% · RAM:{' '}
                          {detail.device.latestMetrics.memoryUsedMb ?? 'n/a'} /{' '}
                          {detail.device.latestMetrics.memoryTotalMb ?? 'n/a'} MB
                        </p>
                        <p className="text-text-tertiary text-xs">
                          Free Disk: {detail.device.latestMetrics.diskFreeGb ?? 'n/a'} GB
                        </p>
                      </>
                    ) : (
                      <p className="text-text-tertiary text-sm">No host metrics reported yet</p>
                    )}
                  </div>
                </div>
              </Card>

              <Card>
                <div className="flex items-start gap-4">
                  <div className="p-3 bg-info-900/30 rounded-lg">
                    <HardDrive size={22} className="text-info-400" />
                  </div>
                  <div>
                    <p className="text-text-tertiary text-xs mb-1">Agent & Connectivity</p>
                    <p className="text-text-primary font-mono text-sm">
                      v{detail.device.agentVersion}
                    </p>
                    <div className="flex items-center gap-2 mt-1">
                      <Badge status={detail.device.heartbeatStatus} />
                      <span className="text-xs text-text-tertiary">
                        {detail.connectedOverWs ? 'WS Connected' : 'WS Disconnected'}
                      </span>
                    </div>
                  </div>
                </div>
              </Card>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="space-y-6">
                <Card>
                  <CardHeader title="Identity & Policy Sync" action={<Shield size={18} />} />
                  <div className="space-y-3 text-sm">
                    <div>
                      <p className="text-text-tertiary text-xs">Lifecycle Status</p>
                      <Badge status={detail.device.status === 'REVOKED' ? 'revoked' : 'active'}>
                        {detail.device.status}
                      </Badge>
                    </div>
                    <div>
                      <p className="text-text-tertiary text-xs">Ed25519 Fingerprint</p>
                      <p className="font-mono text-xs text-text-secondary break-all">
                        {detail.device.keyFingerprint || 'Not enrolled'}
                      </p>
                    </div>
                    <div>
                      <p className="text-text-tertiary text-xs">Effective Policy State</p>
                      {detail.compiledPolicy ? (
                        <div className="space-y-1">
                          <p className="text-text-primary text-xs">
                            Compiled v{detail.compiledPolicy.version} ·{' '}
                            {detail.compiledPolicy.inSyncWithAgent
                              ? 'Applied on Agent (Hash Match)'
                              : 'Pending Delivery / Agent Sync'}
                          </p>
                          <p className="font-mono text-xs text-text-tertiary truncate">
                            {detail.compiledPolicy.policyHash}
                          </p>
                        </div>
                      ) : (
                        <p className="text-text-tertiary text-xs">No compiled policy assigned</p>
                      )}
                    </div>
                    <div>
                      <p className="text-text-tertiary text-xs">Last Heartbeat</p>
                      <p className="text-text-secondary text-xs">
                        {new Date(detail.device.lastSeenAt).toLocaleString()}
                      </p>
                    </div>
                  </div>
                </Card>

                {canManage && (
                  <Card>
                    <CardHeader title="Site & Group Hierarchy" />
                    <div className="space-y-3 text-sm">
                      <div>
                        <label className="block text-xs text-text-tertiary mb-1">Site</label>
                        <select
                          value={selectedSiteId}
                          onChange={(e) => setSelectedSiteId(e.target.value)}
                          className="w-full px-3 py-2 bg-dark-800 border border-dark-600 rounded text-text-primary text-sm"
                        >
                          <option value="">Unassigned</option>
                          {sites.map((s) => (
                            <option key={s.id} value={s.id}>
                              {s.name}
                            </option>
                          ))}
                        </select>
                      </div>
                      <div>
                        <label className="block text-xs text-text-tertiary mb-1">
                          Device Groups
                        </label>
                        {groups.length === 0 ? (
                          <p className="text-xs text-text-tertiary">No groups configured yet.</p>
                        ) : (
                          <div className="space-y-1 max-h-32 overflow-y-auto">
                            {groups.map((g) => (
                              <label
                                key={g.id}
                                className="flex items-center gap-2 text-xs text-text-secondary"
                              >
                                <input
                                  type="checkbox"
                                  checked={selectedGroupIds.includes(g.id)}
                                  onChange={() => toggleGroup(g.id)}
                                />
                                <span>{g.name}</span>
                              </label>
                            ))}
                          </div>
                        )}
                      </div>
                      <Button
                        variant="secondary"
                        size="sm"
                        className="w-full"
                        disabled={savingHierarchy}
                        onClick={() => void handleSaveHierarchy()}
                      >
                        {savingHierarchy ? 'Saving...' : 'Save Hierarchy'}
                      </Button>
                    </div>
                  </Card>
                )}
              </div>

              <div className="lg:col-span-2 space-y-6">
                <Card>
                  <CardHeader
                    title="Remote C2 Commands (Capability-Verified)"
                    subtitle="Only backend-supported commands are dispatchable; unsupported/unsafe commands are honestly disabled"
                    action={<Terminal size={18} />}
                  />
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {detail.capabilities.map((cap) => {
                      const dispatchable =
                        cap.backendEnumSupported &&
                        (cap.classification === 'SUPPORTED' ||
                          cap.classification === 'BLOCKED_BY_PLATFORM' ||
                          cap.classification === 'PARTIALLY_SUPPORTED');
                      return (
                        <div
                          key={cap.command}
                          className="p-3 bg-dark-800 border border-dark-600 rounded-lg flex flex-col justify-between gap-2"
                        >
                          <div>
                            <div className="flex items-center justify-between gap-2 mb-1">
                              <span className="font-mono text-xs text-text-primary font-semibold">
                                {cap.command}
                              </span>
                              <span className="text-[10px] px-2 py-0.5 rounded bg-dark-700 text-text-secondary">
                                {cap.classification}
                              </span>
                            </div>
                            <p className="text-xs text-text-tertiary">{cap.limitationNote}</p>
                          </div>
                          {dispatchable &&
                          canRunCommand(cap.command) &&
                          detail.device.status !== 'REVOKED' ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={issuingCommand === cap.command}
                              onClick={() => void handleIssueCommand(cap.command)}
                            >
                              {issuingCommand === cap.command
                                ? 'Dispatching...'
                                : `Run ${cap.command}`}
                            </Button>
                          ) : (
                            <span className="text-[11px] text-text-disabled">
                              {dispatchable
                                ? HIGH_IMPACT_COMMANDS.has(cap.command)
                                  ? 'Requires devices.manage & active device'
                                  : 'Requires command permission & active device'
                                : 'Disabled by capability policy'}
                            </span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </Card>

                <Card>
                  <CardHeader
                    title="Command Execution History"
                    subtitle="Durable PostgreSQL command ledger"
                  />
                  {detail.recentCommands.length === 0 ? (
                    <p className="text-text-tertiary text-sm">
                      No commands issued to this device yet.
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {detail.recentCommands.map((cmd) => (
                        <div
                          key={cmd.id}
                          className="p-3 bg-dark-800 rounded flex flex-wrap items-center justify-between gap-2 text-xs"
                        >
                          <div>
                            <span className="font-mono text-text-primary font-medium mr-2">
                              {cmd.type}
                            </span>
                            <Badge
                              status={
                                cmd.status === 'SUCCEEDED'
                                  ? 'allowed'
                                  : cmd.status === 'FAILED' || cmd.status === 'EXPIRED'
                                    ? 'blocked'
                                    : 'warned'
                              }
                            >
                              {cmd.status}
                            </Badge>
                            {cmd.errorMessage && (
                              <p className="text-red-300 mt-1">
                                {cmd.errorCode}: {cmd.errorMessage}
                              </p>
                            )}
                            {cmd.resultPayload != null && (
                              <pre className="mt-1 p-2 bg-dark-900 rounded text-[11px] font-mono text-text-secondary overflow-x-auto max-w-xl">
                                {typeof cmd.resultPayload === 'string'
                                  ? cmd.resultPayload
                                  : JSON.stringify(cmd.resultPayload, null, 2)}
                              </pre>
                            )}
                          </div>
                          <span className="text-text-tertiary">
                            {new Date(cmd.createdAt).toLocaleString()}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </Card>

                <Card>
                  <CardHeader
                    title="Recent Sanitized Telemetry Events"
                    subtitle="Latest persisted events from telemetry_activity_events"
                  />
                  {detail.recentActivity.length === 0 ? (
                    <p className="text-text-tertiary text-sm">
                      No activity telemetry recorded for this device yet.
                    </p>
                  ) : (
                    <div className="space-y-3">
                      {detail.recentActivity.map((ev) => (
                        <div
                          key={ev.id}
                          className="p-3 bg-dark-800 rounded flex items-center justify-between gap-3 text-xs"
                        >
                          <div className="flex items-center gap-2 min-w-0">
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
                            <span className="text-text-tertiary">{ev.eventType}</span>
                            <span className="font-mono text-text-primary truncate">
                              {ev.target || '(none)'}
                            </span>
                          </div>
                          <div className="flex items-center gap-1 text-text-tertiary shrink-0">
                            <Clock size={12} />
                            <span>{new Date(ev.timestamp).toLocaleString()}</span>
                          </div>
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
