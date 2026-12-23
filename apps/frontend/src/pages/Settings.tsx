import React, { useEffect, useState } from 'react';
import {
  Shield,
  Users,
  Database,
  Building2,
  RefreshCw,
  AlertCircle,
  Loader2,
  Trash2,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { Card, CardHeader } from '../components/Card';
import { Button } from '../components/Button';
import { Badge } from '../components/Badge';
import { apiRequest, ApiError } from '../core/api/client';
import { useAuth } from '../core/auth/AuthContext';

interface OrgDetails {
  id: string;
  name: string;
  slug: string;
  type: string;
  productEdition: string;
}

interface SiteRow {
  id: string;
  name: string;
  code: string | null;
  timezone: string;
}

interface GroupRow {
  id: string;
  name: string;
  siteId: string | null;
  groupType: string;
}

interface MemberRow {
  id: string;
  userId: string;
  email?: string;
  firstName?: string;
  lastName?: string;
  isActive?: boolean;
  user?: { id: string; email: string; firstName: string; lastName: string };
}

interface RoleRow {
  id: string;
  name: string;
  description: string | null;
  permissions: string[];
}

interface ScopedAssignmentRow {
  id: string;
  userId: string;
  scopeType: 'ORGANIZATION' | 'SITE' | 'GROUP' | 'DEVICE';
  scopeId: string;
  effect: 'ALLOW' | 'DENY';
  revokedAt: string | null;
  role: { id: string; name: string };
  user: { id: string; email: string; firstName: string; lastName: string };
}

interface RetentionPolicyRow {
  category: string;
  retentionDays: number;
  isConfiguredDefault: boolean;
  legalHold: boolean;
  legalHoldReason: string | null;
}

interface SessionRow {
  id: string;
  ipAddress: string | null;
  createdAt: string;
  lastActiveAt: string;
  isCurrent: boolean;
}

export function Settings() {
  const navigate = useNavigate();
  const { organizationId, refreshProfile, logout, hasPermission } = useAuth();

  const [org, setOrg] = useState<OrgDetails | null>(null);
  const [orgNameInput, setOrgNameInput] = useState('');
  const [sites, setSites] = useState<SiteRow[]>([]);
  const [groups, setGroups] = useState<GroupRow[]>([]);
  const [members, setMembers] = useState<MemberRow[]>([]);
  const [roles, setRoles] = useState<RoleRow[]>([]);
  const [scopedAssignments, setScopedAssignments] = useState<ScopedAssignmentRow[]>([]);
  const [retentionPolicies, setRetentionPolicies] = useState<RetentionPolicyRow[]>([]);
  const [sessions, setSessions] = useState<SessionRow[]>([]);

  const [newSiteName, setNewSiteName] = useState('');
  const [newSiteTz, setNewSiteTz] = useState('Asia/Kolkata');
  const [newGroupName, setNewGroupName] = useState('');
  const [newGroupSiteId, setNewGroupSiteId] = useState('');
  const [inviteEmail, setInviteEmail] = useState('');
  const [createdInviteToken, setCreatedInviteToken] = useState('');

  // Scoped RBAC form
  const [scopeUserId, setScopeUserId] = useState('');
  const [scopeRoleId, setScopeRoleId] = useState('');
  const [scopeType, setScopeType] = useState<'ORGANIZATION' | 'SITE' | 'GROUP'>('SITE');
  const [scopeId, setScopeId] = useState('');
  const [scopeEffect, setScopeEffect] = useState<'ALLOW' | 'DENY'>('ALLOW');

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const canManageOrg = hasPermission('organizations.manage');
  const canManageSites = hasPermission('sites.manage');
  const canManageGroups = hasPermission('groups.manage');
  const canWriteUsers = hasPermission('users.write');
  const canManageRoles = hasPermission('roles.manage');
  const canManageRetention = hasPermission('privacy.retention.manage');

  const resolveOrgId = async (): Promise<string | null> => {
    if (organizationId) return organizationId;
    const profile = await refreshProfile();
    return profile?.organizationId ?? null;
  };

  const fetchSettings = async () => {
    setLoading(true);
    setError('');
    try {
      const orgId = await resolveOrgId();
      if (!orgId) {
        setError('Could not resolve your organization context.');
        setLoading(false);
        return;
      }

      const [orgData, siteRows, groupRows, memberRows, roleRows, scopedRows, retRows, sessRes] =
        await Promise.all([
          apiRequest<OrgDetails>(`/api/v1/organizations/${orgId}`),
          apiRequest<SiteRow[]>(`/api/v1/organizations/${orgId}/sites`).catch(() => []),
          apiRequest<GroupRow[]>(`/api/v1/organizations/${orgId}/groups`).catch(() => []),
          apiRequest<MemberRow[]>(`/api/v1/organizations/${orgId}/members`).catch(() => []),
          apiRequest<RoleRow[]>(`/api/v1/organizations/${orgId}/roles`).catch(() => []),
          apiRequest<ScopedAssignmentRow[]>(`/api/v1/organizations/${orgId}/scoped-roles`).catch(
            () => [],
          ),
          apiRequest<RetentionPolicyRow[]>(
            `/api/v1/organizations/${orgId}/privacy/retention-policies`,
          ).catch(() => []),
          apiRequest<{ sessions: SessionRow[] }>('/api/v1/users/me/sessions').catch(() => ({
            sessions: [],
          })),
        ]);

      setOrg(orgData);
      setOrgNameInput(orgData.name);
      setSites(Array.isArray(siteRows) ? siteRows : []);
      setGroups(Array.isArray(groupRows) ? groupRows : []);
      setMembers(Array.isArray(memberRows) ? memberRows : []);
      setRoles(Array.isArray(roleRows) ? roleRows : []);
      setScopedAssignments(Array.isArray(scopedRows) ? scopedRows : []);
      setRetentionPolicies(Array.isArray(retRows) ? retRows : []);
      setSessions(Array.isArray(sessRes?.sessions) ? sessRes.sessions : []);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        await logout();
        navigate('/');
        return;
      }
      setError(err instanceof ApiError ? err.message : 'Failed to load organization settings.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchSettings();
  }, []);

  const handleSaveOrg = async () => {
    if (!org) return;
    setError('');
    setNotice('');
    try {
      await apiRequest(`/api/v1/organizations/${org.id}`, {
        method: 'PATCH',
        body: { name: orgNameInput.trim() },
      });
      setNotice('Organization details persisted to PostgreSQL.');
      await fetchSettings();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not update organization.');
    }
  };

  const handleCreateSite = async () => {
    if (!org || !newSiteName.trim()) return;
    setError('');
    setNotice('');
    try {
      await apiRequest(`/api/v1/organizations/${org.id}/sites`, {
        method: 'POST',
        body: { name: newSiteName.trim(), timezone: newSiteTz },
      });
      setNewSiteName('');
      setNotice('Created new Site.');
      await fetchSettings();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not create site.');
    }
  };

  const handleCreateGroup = async () => {
    if (!org || !newGroupName.trim()) return;
    setError('');
    setNotice('');
    try {
      await apiRequest(`/api/v1/organizations/${org.id}/groups`, {
        method: 'POST',
        body: { name: newGroupName.trim(), siteId: newGroupSiteId || null },
      });
      setNewGroupName('');
      setNotice('Created new Device Group.');
      await fetchSettings();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not create device group.');
    }
  };

  const handleInvite = async () => {
    if (!org || !inviteEmail.trim()) return;
    setError('');
    setNotice('');
    setCreatedInviteToken('');
    try {
      const res = await apiRequest<{ token?: string }>(
        `/api/v1/organizations/${org.id}/invitations`,
        {
          method: 'POST',
          body: { email: inviteEmail.trim() },
        },
      );
      setInviteEmail('');
      setCreatedInviteToken(res.token ?? '');
      setNotice('Invitation created (single-use SHA-256 hash stored server-side).');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not create invitation.');
    }
  };

  const handleAssignScopedRole = async () => {
    if (!org || !scopeUserId || !scopeRoleId) return;
    const targetScopeId = scopeType === 'ORGANIZATION' ? org.id : scopeId;
    if (!targetScopeId) {
      setError('Select a target Site or Group for scoped role assignment.');
      return;
    }
    setError('');
    setNotice('');
    try {
      await apiRequest(`/api/v1/organizations/${org.id}/scoped-roles`, {
        method: 'POST',
        body: {
          userId: scopeUserId,
          roleId: scopeRoleId,
          scopeType,
          scopeId: targetScopeId,
          effect: scopeEffect,
        },
      });
      setNotice(`Assigned ${scopeEffect} scoped role on ${scopeType}.`);
      await fetchSettings();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not assign scoped role.');
    }
  };

  const handleRevokeScopedRole = async (assignmentId: string) => {
    if (!org) return;
    setError('');
    setNotice('');
    try {
      await apiRequest(`/api/v1/organizations/${org.id}/scoped-roles/${assignmentId}`, {
        method: 'DELETE',
        body: { reason: 'REVOKED_FROM_SETTINGS_UI' },
      });
      setNotice('Revoked scoped role assignment and invalidated permission cache.');
      await fetchSettings();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not revoke scoped role.');
    }
  };

  const handleUpdateRetention = async (
    row: RetentionPolicyRow,
    retentionDays: number,
    legalHold: boolean,
  ) => {
    if (!org) return;
    setError('');
    setNotice('');
    try {
      await apiRequest(`/api/v1/organizations/${org.id}/privacy/retention-policies`, {
        method: 'PUT',
        body: {
          category: row.category,
          retentionDays,
          legalHold,
          legalHoldReason: legalHold ? 'Set via Organization Settings UI' : null,
        },
      });
      setNotice(
        `Saved retention policy for ${row.category} (${retentionDays}d, legalHold=${String(legalHold)}).`,
      );
      await fetchSettings();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not update retention policy.');
    }
  };

  const handleDryRunRetention = async () => {
    if (!org) return;
    setError('');
    setNotice('');
    try {
      const res = await apiRequest<{
        categories: Array<{ category: string; eligibleCount: number; status: string }>;
      }>(`/api/v1/organizations/${org.id}/privacy/retention/execute`, {
        method: 'POST',
        body: { dryRun: true },
      });
      const summary = res.categories
        .map((c) => `${c.category}: ${c.eligibleCount} eligible (${c.status})`)
        .join(' | ');
      setNotice(`Retention Dry-Run Complete: ${summary}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Retention dry-run failed.');
    }
  };

  return (
    <div className="flex-1 overflow-auto bg-dark-900">
      <div className="p-8">
        <div className="mb-8 flex items-start justify-between gap-4">
          <div>
            <h1 className="text-text-primary mb-2">Organization, RBAC & Privacy Settings</h1>
            <p className="text-text-tertiary">
              Live organization hierarchy, hierarchical scoped RBAC, retention policies, and active
              sessions
            </p>
          </div>
          <Button variant="secondary" size="sm" onClick={() => void fetchSettings()}>
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
            Refresh
          </Button>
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

        {loading && !org ? (
          <div className="py-20 flex justify-center" role="status">
            <Loader2 size={32} className="animate-spin text-indigo-500" />
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Organization Profile */}
            <Card>
              <CardHeader title="Organization Profile" action={<Building2 size={18} />} />
              {org ? (
                <div className="space-y-4 text-sm">
                  <div>
                    <label className="block text-xs text-text-tertiary mb-1">
                      Organization Name
                    </label>
                    <input
                      value={orgNameInput}
                      onChange={(e) => setOrgNameInput(e.target.value)}
                      disabled={!canManageOrg}
                      className="w-full px-3 py-2 bg-dark-800 border border-dark-600 rounded text-text-primary"
                    />
                  </div>
                  <div className="flex flex-wrap gap-3 text-xs text-text-tertiary">
                    <span>Slug: {org.slug}</span>
                    <span>Edition: {org.productEdition}</span>
                    <span>Type: {org.type}</span>
                  </div>
                  {canManageOrg && (
                    <Button variant="primary" size="sm" onClick={() => void handleSaveOrg()}>
                      Save Organization Name
                    </Button>
                  )}
                </div>
              ) : (
                <p className="text-text-tertiary text-sm">Organization details unavailable.</p>
              )}
            </Card>

            {/* Active Sessions & Honest Security Capabilities */}
            <Card>
              <CardHeader
                title="Active Sessions & Security Controls"
                action={<Shield size={18} />}
              />
              <div className="space-y-3 text-xs">
                <div className="p-3 bg-dark-800 rounded flex items-center justify-between">
                  <span>Multi-Factor Authentication (TOTP/WebAuthn)</span>
                  <Badge status="inactive">NOT IMPLEMENTED</Badge>
                </div>
                <p className="text-text-tertiary">
                  Active authenticated sessions ({sessions.length}):
                </p>
                {sessions.length === 0 ? (
                  <p className="text-text-disabled">No active sessions returned.</p>
                ) : (
                  sessions.map((s) => (
                    <div
                      key={s.id}
                      className="p-2 bg-dark-800 rounded flex items-center justify-between font-mono"
                    >
                      <span>
                        {s.ipAddress || 'unknown IP'} · {new Date(s.lastActiveAt).toLocaleString()}
                      </span>
                      {s.isCurrent && <Badge status="active">CURRENT</Badge>}
                    </div>
                  ))
                )}
              </div>
            </Card>

            {/* Hierarchy: Sites & Device Groups */}
            <Card>
              <CardHeader title="Sites & Device Groups" action={<Database size={18} />} />
              <div className="space-y-4 text-sm">
                <div>
                  <p className="text-xs text-text-tertiary mb-2">Sites ({sites.length})</p>
                  <div className="space-y-1 mb-2">
                    {sites.map((s) => (
                      <div
                        key={s.id}
                        className="px-3 py-1.5 bg-dark-800 rounded text-xs flex justify-between"
                      >
                        <span className="text-text-primary">{s.name}</span>
                        <span className="text-text-tertiary font-mono">{s.timezone}</span>
                      </div>
                    ))}
                    {sites.length === 0 && (
                      <p className="text-xs text-text-disabled">No sites configured yet.</p>
                    )}
                  </div>
                  {canManageSites && (
                    <div className="flex gap-2">
                      <input
                        placeholder="New site name (e.g. Bengaluru Lab)"
                        value={newSiteName}
                        onChange={(e) => setNewSiteName(e.target.value)}
                        className="flex-1 px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-xs text-text-primary"
                      />
                      <input
                        value={newSiteTz}
                        onChange={(e) => setNewSiteTz(e.target.value)}
                        className="w-32 px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-xs text-text-primary"
                      />
                      <Button variant="secondary" size="sm" onClick={() => void handleCreateSite()}>
                        Add Site
                      </Button>
                    </div>
                  )}
                </div>

                <div className="pt-3 border-t border-dark-600">
                  <p className="text-xs text-text-tertiary mb-2">Device Groups ({groups.length})</p>
                  <div className="space-y-1 mb-2">
                    {groups.map((g) => (
                      <div
                        key={g.id}
                        className="px-3 py-1.5 bg-dark-800 rounded text-xs flex justify-between"
                      >
                        <span className="text-text-primary">{g.name}</span>
                        <span className="text-text-tertiary">{g.groupType}</span>
                      </div>
                    ))}
                    {groups.length === 0 && (
                      <p className="text-xs text-text-disabled">No device groups configured yet.</p>
                    )}
                  </div>
                  {canManageGroups && (
                    <div className="flex gap-2">
                      <input
                        placeholder="New group name (e.g. Cohort-2026)"
                        value={newGroupName}
                        onChange={(e) => setNewGroupName(e.target.value)}
                        className="flex-1 px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-xs text-text-primary"
                      />
                      <select
                        value={newGroupSiteId}
                        onChange={(e) => setNewGroupSiteId(e.target.value)}
                        className="px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-xs text-text-primary"
                      >
                        <option value="">Org-level</option>
                        {sites.map((s) => (
                          <option key={s.id} value={s.id}>
                            {s.name}
                          </option>
                        ))}
                      </select>
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => void handleCreateGroup()}
                      >
                        Add Group
                      </Button>
                    </div>
                  )}
                </div>
              </div>
            </Card>

            {/* Members, Invitations & Hierarchical Scoped RBAC */}
            <Card>
              <CardHeader title="Members & Hierarchical Scoped RBAC" action={<Users size={18} />} />
              <div className="space-y-4 text-xs">
                {canWriteUsers && (
                  <div className="space-y-2">
                    <div className="flex gap-2">
                      <input
                        type="email"
                        placeholder="Invite member by email..."
                        value={inviteEmail}
                        onChange={(e) => setInviteEmail(e.target.value)}
                        className="flex-1 px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-text-primary"
                      />
                      <Button variant="secondary" size="sm" onClick={() => void handleInvite()}>
                        Invite
                      </Button>
                    </div>
                    {createdInviteToken && (
                      <p className="font-mono text-[11px] p-2 bg-dark-800 rounded text-indigo-300 break-all">
                        Invitation token (shown once): {createdInviteToken}
                      </p>
                    )}
                  </div>
                )}

                {canManageRoles && members.length > 0 && roles.length > 0 && (
                  <div className="pt-3 border-t border-dark-600 space-y-2">
                    <p className="text-text-tertiary">Assign Hierarchical Scope Grant</p>
                    <div className="grid grid-cols-2 gap-2">
                      <select
                        value={scopeUserId}
                        onChange={(e) => setScopeUserId(e.target.value)}
                        className="px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-text-primary"
                      >
                        <option value="">Select Member...</option>
                        {members.map((m) => {
                          const uid = m.user?.id ?? m.userId;
                          const label = m.user?.email ?? m.email ?? uid;
                          return (
                            <option key={m.id} value={uid}>
                              {label}
                            </option>
                          );
                        })}
                      </select>
                      <select
                        value={scopeRoleId}
                        onChange={(e) => setScopeRoleId(e.target.value)}
                        className="px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-text-primary"
                      >
                        <option value="">Select Role...</option>
                        {roles
                          .filter((r) => r.name !== 'SUPER_ADMIN')
                          .map((r) => (
                            <option key={r.id} value={r.id}>
                              {r.name}
                            </option>
                          ))}
                      </select>
                      <select
                        value={scopeType}
                        onChange={(e) => {
                          setScopeType(e.target.value as 'ORGANIZATION' | 'SITE' | 'GROUP');
                          setScopeId('');
                        }}
                        className="px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-text-primary"
                      >
                        <option value="SITE">SITE</option>
                        <option value="GROUP">GROUP</option>
                        <option value="ORGANIZATION">ORGANIZATION</option>
                      </select>
                      <select
                        value={scopeEffect}
                        onChange={(e) => setScopeEffect(e.target.value as 'ALLOW' | 'DENY')}
                        className="px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-text-primary"
                      >
                        <option value="ALLOW">ALLOW</option>
                        <option value="DENY">DENY (Explicit Override)</option>
                      </select>
                    </div>
                    {scopeType === 'SITE' && (
                      <select
                        value={scopeId}
                        onChange={(e) => setScopeId(e.target.value)}
                        className="w-full px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-text-primary"
                      >
                        <option value="">Select Site...</option>
                        {sites.map((s) => (
                          <option key={s.id} value={s.id}>
                            {s.name}
                          </option>
                        ))}
                      </select>
                    )}
                    {scopeType === 'GROUP' && (
                      <select
                        value={scopeId}
                        onChange={(e) => setScopeId(e.target.value)}
                        className="w-full px-2 py-1.5 bg-dark-800 border border-dark-600 rounded text-text-primary"
                      >
                        <option value="">Select Group...</option>
                        {groups.map((g) => (
                          <option key={g.id} value={g.id}>
                            {g.name}
                          </option>
                        ))}
                      </select>
                    )}
                    <Button
                      variant="secondary"
                      size="sm"
                      className="w-full"
                      onClick={() => void handleAssignScopedRole()}
                    >
                      Assign Scoped Role
                    </Button>
                  </div>
                )}

                <div className="pt-3 border-t border-dark-600 space-y-1 max-h-40 overflow-y-auto">
                  <p className="text-text-tertiary">
                    Active Scoped Grants ({scopedAssignments.filter((a) => !a.revokedAt).length})
                  </p>
                  {scopedAssignments
                    .filter((a) => !a.revokedAt)
                    .map((a) => (
                      <div
                        key={a.id}
                        className="p-2 bg-dark-800 rounded flex items-center justify-between gap-2"
                      >
                        <span>
                          {a.user.email} → <strong>{a.role.name}</strong> ({a.effect} on{' '}
                          {a.scopeType})
                        </span>
                        {canManageRoles && (
                          <button
                            onClick={() => void handleRevokeScopedRole(a.id)}
                            className="text-red-400 hover:text-red-300"
                            title="Revoke assignment"
                          >
                            <Trash2 size={13} />
                          </button>
                        )}
                      </div>
                    ))}
                </div>
              </div>
            </Card>

            {/* Privacy Retention Policies & Legal Hold */}
            <Card className="lg:col-span-2">
              <CardHeader
                title="Data Privacy Retention & Legal Hold Governance"
                subtitle="Defaults are conservative starting points — configure per institutional data governance policy"
                action={
                  canManageRetention ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => void handleDryRunRetention()}
                    >
                      Dry-Run Retention Plan
                    </Button>
                  ) : undefined
                }
              />
              {retentionPolicies.length === 0 ? (
                <p className="text-text-tertiary text-sm">
                  Retention policies unavailable (requires privacy.read permission).
                </p>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
                  {retentionPolicies.map((rp) => (
                    <div
                      key={rp.category}
                      className="p-3 bg-dark-800 border border-dark-600 rounded space-y-2"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-text-primary font-semibold">
                          {rp.category}
                        </span>
                        <Badge status={rp.legalHold ? 'blocked' : 'active'}>
                          {rp.legalHold ? 'LEGAL HOLD' : `${rp.retentionDays}d`}
                        </Badge>
                      </div>
                      <p className="text-text-tertiary">
                        {rp.isConfiguredDefault
                          ? 'Default value (unconfigured)'
                          : 'Configured by organization'}
                      </p>
                      {canManageRetention && (
                        <div className="flex items-center gap-2 pt-1">
                          <select
                            aria-label={`Retention days for ${rp.category}`}
                            value={rp.retentionDays}
                            onChange={(e) =>
                              void handleUpdateRetention(rp, Number(e.target.value), rp.legalHold)
                            }
                            className="px-2 py-1 bg-dark-900 border border-dark-600 rounded text-text-primary"
                          >
                            <option value={7}>7 days</option>
                            <option value={30}>30 days</option>
                            <option value={90}>90 days</option>
                            <option value={180}>180 days</option>
                            <option value={365}>365 days</option>
                          </select>
                          <Button
                            variant={rp.legalHold ? 'danger' : 'secondary'}
                            size="sm"
                            onClick={() =>
                              void handleUpdateRetention(rp, rp.retentionDays, !rp.legalHold)
                            }
                          >
                            {rp.legalHold ? 'Release Hold' : 'Set Legal Hold'}
                          </Button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </div>
        )}
      </div>
    </div>
  );
}
