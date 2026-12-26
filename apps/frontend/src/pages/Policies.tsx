import React, { useEffect, useState } from 'react';
import {
  Shield,
  Plus,
  FileText,
  Globe,
  MonitorPlay,
  Clock,
  RefreshCw,
  AlertCircle,
  Loader2,
  Trash2,
  Send,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { Card, CardHeader } from '../components/Card';
import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/Table';
import { apiRequest, ApiError } from '../core/api/client';
import { useAuth } from '../core/auth/AuthContext';

interface PolicyVersionRow {
  id: string;
  versionNumber: number;
  configuration: Record<string, unknown>;
  createdAt: string;
}

interface PolicyAssignmentRow {
  id: string;
  targetType: 'TENANT' | 'ORGANIZATION' | 'SITE' | 'GROUP' | 'USER' | 'DEVICE';
  targetId: string;
  priority: number;
}

interface PolicyRow {
  id: string;
  name: string;
  description: string | null;
  category: string;
  status: 'DRAFT' | 'ACTIVE' | 'ARCHIVED';
  updatedAt: string;
  versions?: PolicyVersionRow[];
  assignments?: PolicyAssignmentRow[];
}

interface DeviceRow {
  id: string;
  hostname: string;
}

interface SiteRow {
  id: string;
  name: string;
}

interface GroupRow {
  id: string;
  name: string;
}

interface PreviewResult {
  deviceId: string;
  hostname: string;
  matchedPoliciesCount: number;
  policyHash: string;
  inSyncWithAgent: boolean;
  compiledConfiguration: Record<string, unknown>;
}

function categoryIcon(category: string) {
  const c = category.toLowerCase();
  if (c.includes('web')) return <Globe size={16} />;
  if (c.includes('app')) return <MonitorPlay size={16} />;
  if (c.includes('focus') || c.includes('time')) return <Clock size={16} />;
  return <FileText size={16} />;
}

export function Policies() {
  const navigate = useNavigate();
  const { organizationId, refreshProfile, logout, hasPermission } = useAuth();

  const [policies, setPolicies] = useState<PolicyRow[]>([]);
  const [selectedPolicy, setSelectedPolicy] = useState<PolicyRow | null>(null);
  const [devices, setDevices] = useState<DeviceRow[]>([]);
  const [sites, setSites] = useState<SiteRow[]>([]);
  const [groups, setGroups] = useState<GroupRow[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // Create policy form state
  const [showCreate, setShowCreate] = useState(false);
  const [newName, setNewName] = useState('');
  const [newCategory, setNewCategory] = useState('WEB_FILTERING');
  const [newStatus, setNewStatus] = useState<'DRAFT' | 'ACTIVE'>('DRAFT');
  const [newDesc, setNewDesc] = useState('');
  const [newConfigJson, setNewConfigJson] = useState(
    '{\n  "blockedDomains": [],\n  "blockedApps": []\n}',
  );
  const [submitting, setSubmitting] = useState(false);

  // Version & Assignment state
  const [newVersionJson, setNewVersionJson] = useState('');
  const [assignTargetType, setAssignTargetType] = useState<
    'ORGANIZATION' | 'SITE' | 'GROUP' | 'DEVICE'
  >('ORGANIZATION');
  const [assignTargetId, setAssignTargetId] = useState('');
  const [assignPriority, setAssignPriority] = useState(10);

  // Real Backend Compiled Policy Preview
  const [previewDeviceId, setPreviewDeviceId] = useState('');
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewResult, setPreviewResult] = useState<PreviewResult | null>(null);

  const canManage = hasPermission('policies.manage');

  const resolveOrgId = async (): Promise<string | null> => {
    if (organizationId) return organizationId;
    const profile = await refreshProfile();
    return profile?.organizationId ?? null;
  };

  const fetchAll = async () => {
    setLoading(true);
    setError('');
    try {
      const orgId = await resolveOrgId();
      if (!orgId) {
        setError('Could not resolve your organization context.');
        setLoading(false);
        return;
      }

      const [policyList, devRes, siteList, groupList] = await Promise.all([
        apiRequest<PolicyRow[]>('/api/v1/policies'),
        apiRequest<{ devices?: DeviceRow[] } | DeviceRow[]>(
          `/api/v1/organizations/${orgId}/devices?paginated=true&limit=100`,
        ).catch(() => []),
        apiRequest<SiteRow[]>(`/api/v1/organizations/${orgId}/sites`).catch(() => []),
        apiRequest<GroupRow[]>(`/api/v1/organizations/${orgId}/groups`).catch(() => []),
      ]);

      const rows = Array.isArray(policyList) ? policyList : [];
      const resolvedDevices = Array.isArray(devRes)
        ? devRes
        : Array.isArray(devRes?.devices)
          ? devRes.devices
          : [];
      setPolicies(rows);
      setDevices(resolvedDevices);
      setSites(Array.isArray(siteList) ? siteList : []);
      setGroups(Array.isArray(groupList) ? groupList : []);

      if (selectedPolicy) {
        const refreshed = rows.find((p) => p.id === selectedPolicy.id) ?? null;
        setSelectedPolicy(refreshed);
      }
      if (!assignTargetId && orgId) {
        setAssignTargetId(orgId);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await logout();
        navigate('/');
        return;
      }
      setPolicies([]);
      setError(err instanceof ApiError ? err.message : 'Could not load policies.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchAll();
  }, []);

  const handleSelectPolicy = async (policy: PolicyRow) => {
    setNotice('');
    setError('');
    try {
      const detailed = await apiRequest<PolicyRow>(`/api/v1/policies/${policy.id}`);
      setSelectedPolicy(detailed);
      const latest = detailed.versions?.[0]?.configuration ?? {};
      setNewVersionJson(JSON.stringify(latest, null, 2));
    } catch (err) {
      setSelectedPolicy(policy);
      setError(err instanceof ApiError ? err.message : 'Failed to load full policy details.');
    }
  };

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    let parsedConfig: Record<string, unknown>;
    try {
      parsedConfig = JSON.parse(newConfigJson) as Record<string, unknown>;
    } catch {
      setError('Policy configuration must be valid JSON.');
      return;
    }

    setSubmitting(true);
    try {
      await apiRequest('/api/v1/policies', {
        method: 'POST',
        body: {
          name: newName.trim(),
          category: newCategory.trim(),
          status: newStatus,
          description: newDesc.trim() || null,
          configuration: parsedConfig,
        },
      });
      setShowCreate(false);
      setNewName('');
      setNewDesc('');
      setNotice(
        `Policy created (${newStatus}). Note: saving a policy does NOT apply it to endpoints until assigned and synced by the agent.`,
      );
      await fetchAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create policy.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleStatusChange = async (
    policy: PolicyRow,
    nextStatus: 'DRAFT' | 'ACTIVE' | 'ARCHIVED',
  ) => {
    setError('');
    setNotice('');
    try {
      await apiRequest(`/api/v1/policies/${policy.id}`, {
        method: 'PATCH',
        body: { status: nextStatus },
      });
      setNotice(`Policy status updated to ${nextStatus} and affected device targets recompiled.`);
      await fetchAll();
      await handleSelectPolicy(policy);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update policy status.');
    }
  };

  const handleCreateVersion = async () => {
    if (!selectedPolicy) return;
    setError('');
    setNotice('');
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(newVersionJson) as Record<string, unknown>;
    } catch {
      setError('Version configuration must be valid JSON.');
      return;
    }
    try {
      await apiRequest(`/api/v1/policies/${selectedPolicy.id}/versions`, {
        method: 'POST',
        body: { configuration: parsed },
      });
      setNotice('Published new policy version and triggered target device recompilation.');
      await fetchAll();
      await handleSelectPolicy(selectedPolicy);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create policy version.');
    }
  };

  const handleAssign = async () => {
    if (!selectedPolicy) return;
    setError('');
    setNotice('');
    const orgId = await resolveOrgId();
    const resolvedTargetId = assignTargetType === 'ORGANIZATION' ? orgId : assignTargetId;
    if (!resolvedTargetId) {
      setError('Select a valid target for policy assignment.');
      return;
    }
    try {
      await apiRequest(`/api/v1/policies/${selectedPolicy.id}/assignments`, {
        method: 'POST',
        body: {
          targetType: assignTargetType,
          targetId: resolvedTargetId,
          priority: assignPriority,
        },
      });
      setNotice(
        `Assigned policy to ${assignTargetType}. Effective policy compiled; endpoints will apply on next sync.`,
      );
      await fetchAll();
      await handleSelectPolicy(selectedPolicy);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to assign policy.');
    }
  };

  const handleDelete = async (policy: PolicyRow) => {
    if (
      typeof window !== 'undefined' &&
      !window.confirm(
        `Archive and delete policy "${policy.name}"? Assigned devices will be recompiled.`,
      )
    ) {
      return;
    }
    setError('');
    setNotice('');
    try {
      await apiRequest(`/api/v1/policies/${policy.id}`, { method: 'DELETE' });
      setSelectedPolicy(null);
      setNotice(`Archived and soft-deleted policy "${policy.name}".`);
      await fetchAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete policy.');
    }
  };

  const handlePreview = async () => {
    if (!previewDeviceId) {
      setError('Select a device to preview its real compiled policy.');
      return;
    }
    setPreviewLoading(true);
    setError('');
    try {
      const res = await apiRequest<PreviewResult>('/api/v1/policies/preview', {
        method: 'POST',
        body: { deviceId: previewDeviceId },
      });
      setPreviewResult(res);
    } catch (err) {
      setPreviewResult(null);
      setError(err instanceof ApiError ? err.message : 'Could not compile policy preview.');
    } finally {
      setPreviewLoading(false);
    }
  };

  return (
    <div className="flex-1 overflow-auto bg-dark-900">
      <div className="p-8">
        <div className="mb-8 flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-text-primary mb-2">Policy Management</h1>
            <p className="text-text-tertiary">
              Author, version, assign, and preview compiled endpoint enforcement policies
            </p>
          </div>
          <div className="flex gap-2">
            <Button variant="secondary" size="sm" onClick={() => void fetchAll()}>
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
              Refresh
            </Button>
            {canManage && (
              <Button variant="primary" size="sm" onClick={() => setShowCreate((v) => !v)}>
                <Plus size={14} />
                {showCreate ? 'Close Form' : 'New Policy'}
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

        {notice && (
          <div className="mb-6 p-4 bg-indigo-500/10 border border-indigo-500/20 rounded-xl text-indigo-300 text-sm">
            {notice}
          </div>
        )}

        {showCreate && canManage && (
          <Card className="mb-6">
            <CardHeader
              title="Create New Policy"
              subtitle="Persisted to PostgreSQL with initial version v1"
            />
            <form onSubmit={(e) => void handleCreatePolicy(e)} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs text-text-secondary mb-1">Policy Name</label>
                  <input
                    required
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    placeholder="e.g. Exam Lab Web Restriction"
                    className="w-full px-3 py-2 bg-dark-800 border border-dark-600 rounded text-text-primary text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs text-text-secondary mb-1">Category</label>
                  <select
                    value={newCategory}
                    onChange={(e) => setNewCategory(e.target.value)}
                    className="w-full px-3 py-2 bg-dark-800 border border-dark-600 rounded text-text-primary text-sm"
                  >
                    <option value="WEB_FILTERING">WEB_FILTERING</option>
                    <option value="APP_CONTROL">APP_CONTROL</option>
                    <option value="USB_STORAGE">USB_STORAGE</option>
                    <option value="FOCUS_MODE">FOCUS_MODE</option>
                    <option value="SECURITY">SECURITY</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-text-secondary mb-1">Initial Status</label>
                  <select
                    value={newStatus}
                    onChange={(e) => setNewStatus(e.target.value as 'DRAFT' | 'ACTIVE')}
                    className="w-full px-3 py-2 bg-dark-800 border border-dark-600 rounded text-text-primary text-sm"
                  >
                    <option value="DRAFT">DRAFT (saved, not enforced)</option>
                    <option value="ACTIVE">ACTIVE (compiled once assigned)</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs text-text-secondary mb-1">Description</label>
                <input
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                  placeholder="Purpose and operational scope"
                  className="w-full px-3 py-2 bg-dark-800 border border-dark-600 rounded text-text-primary text-sm"
                />
              </div>
              <div>
                <label className="block text-xs text-text-secondary mb-1">
                  Configuration (JSON)
                </label>
                <textarea
                  rows={4}
                  value={newConfigJson}
                  onChange={(e) => setNewConfigJson(e.target.value)}
                  className="w-full px-3 py-2 bg-dark-800 border border-dark-600 rounded text-text-primary font-mono text-xs"
                />
              </div>
              <Button type="submit" variant="primary" size="sm" disabled={submitting}>
                {submitting ? 'Creating...' : 'Create Policy'}
              </Button>
            </form>
          </Card>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <Card className="lg:col-span-2" padding={false}>
            <div className="p-6 border-b border-dark-600">
              <h3 className="text-text-primary">Organization Policies</h3>
              <p className="text-text-tertiary text-sm mt-1">
                Distinguishes Draft, Active/Compiled, and Archived lifecycle states
              </p>
            </div>
            {loading ? (
              <div className="p-12 flex justify-center" role="status">
                <Loader2 size={28} className="animate-spin text-indigo-500" />
              </div>
            ) : policies.length === 0 ? (
              <div className="p-12 text-center text-text-tertiary text-sm">
                No policies created for this organization yet.
              </div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Policy Name</TableHead>
                    <TableHead>Category</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Updated</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {policies.map((policy) => (
                    <TableRow
                      key={policy.id}
                      onClick={() => void handleSelectPolicy(policy)}
                      className={`cursor-pointer ${selectedPolicy?.id === policy.id ? 'bg-dark-700' : ''}`}
                    >
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span className="text-text-tertiary">
                            {categoryIcon(policy.category)}
                          </span>
                          <div>
                            <p className="text-text-primary">{policy.name}</p>
                            {policy.description && (
                              <p className="text-text-tertiary text-xs truncate max-w-xs">
                                {policy.description}
                              </p>
                            )}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell>
                        <span className="px-2 py-0.5 bg-dark-700 text-text-secondary rounded text-xs font-mono">
                          {policy.category}
                        </span>
                      </TableCell>
                      <TableCell>
                        <Badge
                          status={
                            policy.status === 'ACTIVE'
                              ? 'active'
                              : policy.status === 'DRAFT'
                                ? 'warning'
                                : 'inactive'
                          }
                        >
                          {policy.status}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-text-tertiary text-xs">
                        {new Date(policy.updatedAt).toLocaleString()}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </Card>

          <div>
            {selectedPolicy ? (
              <Card>
                <CardHeader
                  title={selectedPolicy.name}
                  subtitle={`Status: ${selectedPolicy.status}`}
                />
                <div className="space-y-4 text-sm">
                  {canManage && (
                    <div className="flex flex-wrap gap-2">
                      {selectedPolicy.status !== 'ACTIVE' && (
                        <Button
                          variant="primary"
                          size="sm"
                          onClick={() => void handleStatusChange(selectedPolicy, 'ACTIVE')}
                        >
                          Publish (ACTIVE)
                        </Button>
                      )}
                      {selectedPolicy.status === 'ACTIVE' && (
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => void handleStatusChange(selectedPolicy, 'DRAFT')}
                        >
                          Revert to DRAFT
                        </Button>
                      )}
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={() => void handleDelete(selectedPolicy)}
                      >
                        <Trash2 size={14} />
                        Archive / Delete
                      </Button>
                    </div>
                  )}

                  <div className="pt-3 border-t border-dark-600">
                    <p className="text-xs text-text-tertiary mb-1">
                      Versions ({selectedPolicy.versions?.length ?? 0})
                    </p>
                    <textarea
                      rows={5}
                      value={newVersionJson}
                      onChange={(e) => setNewVersionJson(e.target.value)}
                      disabled={!canManage}
                      className="w-full px-2 py-2 bg-dark-800 border border-dark-600 rounded font-mono text-xs text-text-primary"
                    />
                    {canManage && (
                      <Button
                        variant="secondary"
                        size="sm"
                        className="w-full mt-2"
                        onClick={() => void handleCreateVersion()}
                      >
                        Save New Version & Recompile
                      </Button>
                    )}
                  </div>

                  {canManage && (
                    <div className="pt-3 border-t border-dark-600 space-y-2">
                      <p className="text-xs text-text-tertiary">Assign Policy Target</p>
                      <select
                        value={assignTargetType}
                        onChange={(e) => {
                          const next = e.target.value as
                            'ORGANIZATION' | 'SITE' | 'GROUP' | 'DEVICE';
                          setAssignTargetType(next);
                          setAssignTargetId(next === 'ORGANIZATION' ? (organizationId ?? '') : '');
                        }}
                        className="w-full px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-xs text-text-primary"
                      >
                        <option value="ORGANIZATION">Organization-wide</option>
                        <option value="SITE">Site</option>
                        <option value="GROUP">Device Group</option>
                        <option value="DEVICE">Single Device</option>
                      </select>

                      {assignTargetType === 'SITE' && (
                        <select
                          value={assignTargetId}
                          onChange={(e) => setAssignTargetId(e.target.value)}
                          className="w-full px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-xs text-text-primary"
                        >
                          <option value="">Select Site...</option>
                          {sites.map((s) => (
                            <option key={s.id} value={s.id}>
                              {s.name}
                            </option>
                          ))}
                        </select>
                      )}
                      {assignTargetType === 'GROUP' && (
                        <select
                          value={assignTargetId}
                          onChange={(e) => setAssignTargetId(e.target.value)}
                          className="w-full px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-xs text-text-primary"
                        >
                          <option value="">Select Group...</option>
                          {groups.map((g) => (
                            <option key={g.id} value={g.id}>
                              {g.name}
                            </option>
                          ))}
                        </select>
                      )}
                      {assignTargetType === 'DEVICE' && (
                        <select
                          value={assignTargetId}
                          onChange={(e) => setAssignTargetId(e.target.value)}
                          className="w-full px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-xs text-text-primary"
                        >
                          <option value="">Select Device...</option>
                          {devices.map((d) => (
                            <option key={d.id} value={d.id}>
                              {d.hostname}
                            </option>
                          ))}
                        </select>
                      )}
                      <div className="flex items-center gap-2">
                        <label className="text-xs text-text-tertiary">Priority:</label>
                        <input
                          type="number"
                          min={0}
                          max={1000}
                          value={assignPriority}
                          onChange={(e) => setAssignPriority(Number(e.target.value))}
                          className="w-24 px-2 py-1 bg-dark-800 border border-dark-600 rounded text-xs text-text-primary"
                        />
                      </div>
                      <Button
                        variant="secondary"
                        size="sm"
                        className="w-full"
                        onClick={() => void handleAssign()}
                      >
                        <Send size={13} />
                        Assign & Compile
                      </Button>
                    </div>
                  )}

                  {selectedPolicy.assignments && selectedPolicy.assignments.length > 0 && (
                    <div className="pt-3 border-t border-dark-600">
                      <p className="text-xs text-text-tertiary mb-1">
                        Active Assignments ({selectedPolicy.assignments.length})
                      </p>
                      <div className="space-y-1 max-h-32 overflow-y-auto">
                        {selectedPolicy.assignments.map((a) => (
                          <div
                            key={a.id}
                            className="text-xs px-2 py-1 bg-dark-800 rounded flex justify-between font-mono text-text-secondary"
                          >
                            <span>{a.targetType}</span>
                            <span>p={a.priority}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </Card>
            ) : (
              <Card>
                <div className="text-center py-12">
                  <div className="inline-flex p-4 bg-dark-800 rounded-full mb-4">
                    <Shield size={32} className="text-text-disabled" />
                  </div>
                  <h4 className="text-text-primary mb-2">No Policy Selected</h4>
                  <p className="text-text-tertiary text-sm">
                    Select a policy to inspect versions, assign targets, or change lifecycle state.
                  </p>
                </div>
              </Card>
            )}
          </div>
        </div>

        {/* Real Server-Side Compiled Policy Preview */}
        <Card className="mt-6">
          <CardHeader
            title="Live Effective Policy Compiler Preview"
            subtitle="Executes backend PolicyCompilerService against actual device assignments (no fake client-side simulation)"
          />
          <div className="flex flex-col sm:flex-row gap-3">
            <select
              value={previewDeviceId}
              onChange={(e) => setPreviewDeviceId(e.target.value)}
              className="flex-1 px-3 py-2 bg-dark-800 border border-dark-600 text-text-primary rounded-md text-sm"
            >
              <option value="">Select an enrolled device...</option>
              {devices.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.hostname} ({d.id.slice(0, 8)})
                </option>
              ))}
            </select>
            <Button
              variant="secondary"
              size="md"
              disabled={previewLoading}
              onClick={() => void handlePreview()}
            >
              {previewLoading ? 'Compiling...' : 'Preview Compiled Policy'}
            </Button>
          </div>
          {previewResult && (
            <div className="mt-4 p-4 bg-dark-800 border border-dark-600 rounded-md space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-text-primary font-medium">
                  {previewResult.hostname} · {previewResult.matchedPoliciesCount} applicable policy
                  assignment(s)
                </span>
                <Badge status={previewResult.inSyncWithAgent ? 'healthy' : 'degraded'}>
                  {previewResult.inSyncWithAgent
                    ? 'APPLIED ON AGENT'
                    : 'COMPILED / PENDING AGENT SYNC'}
                </Badge>
              </div>
              <p className="font-mono text-text-tertiary break-all">
                SHA-256: {previewResult.policyHash}
              </p>
              <pre className="p-3 bg-dark-900 rounded overflow-x-auto text-text-secondary font-mono">
                {JSON.stringify(previewResult.compiledConfiguration, null, 2)}
              </pre>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
