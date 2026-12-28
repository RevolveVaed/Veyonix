import React, { useEffect, useState } from 'react';
import { Shield, LogOut, Laptop, CheckCircle2, Info, Loader2, AlertCircle } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { Card, CardHeader } from '../components/Card';
import { Badge } from '../components/Badge';
import { APP_NAME } from '../core/api/client';
import { useAuth } from '../core/auth/AuthContext';

export function Student() {
  const navigate = useNavigate();
  const { user, logout, refreshProfile } = useAuth();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    setLoading(true);
    setError('');
    void refreshProfile()
      .then((profile) => {
        if (!profile) {
          setError('Unable to refresh your latest profile and assigned devices from the server.');
        }
      })
      .finally(() => setLoading(false));
  }, [refreshProfile]);

  const handleLogout = async () => {
    await logout();
    navigate('/');
  };

  const assignedDevices = user?.assignedDevices ?? [];

  return (
    <div className="min-h-screen bg-dark-900">
      <div className="bg-dark-950 border-b border-dark-700 p-4">
        <div className="max-w-4xl mx-auto flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 bg-dark-850 border border-dark-600 rounded-lg flex items-center justify-center">
              <Shield size={20} className="text-text-secondary" />
            </div>
            <div>
              <h3 className="text-text-primary">{APP_NAME}</h3>
              <p className="text-text-tertiary text-sm">Managed Endpoint User Portal</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="flex items-center gap-2 px-4 py-2 text-text-tertiary hover:text-text-secondary hover:bg-dark-850 rounded-md transition-colors text-sm"
          >
            <LogOut size={16} />
            <span>Sign Out</span>
          </button>
        </div>
      </div>

      <div className="max-w-4xl mx-auto px-8 py-8 space-y-6">
        {error && (
          <div
            role="alert"
            className="p-4 bg-red-500/10 border border-red-500/20 rounded-xl flex items-center gap-3"
          >
            <AlertCircle size={18} className="text-red-400 shrink-0" />
            <p className="text-red-300 text-sm">{error}</p>
          </div>
        )}
        <Card>
          <CardHeader
            title={`Signed in as ${user ? `${user.firstName} ${user.lastName}`.trim() || user.email : 'User'}`}
            subtitle={user?.email ?? ''}
          />
          <div className="flex flex-wrap gap-3 text-xs text-text-tertiary">
            <span>Role: {user?.role ?? 'MEMBER'}</span>
            <span>
              Email Verified: {user?.isEmailVerified ? 'Verified' : 'Pending verification'}
            </span>
          </div>
        </Card>

        <Card>
          <CardHeader
            title="Your Assigned Institutional Devices"
            subtitle="Live device assignments from Veyonix Control Plane"
          />
          {loading && assignedDevices.length === 0 ? (
            <div className="py-8 flex justify-center" role="status">
              <Loader2 size={24} className="animate-spin text-indigo-500" />
            </div>
          ) : assignedDevices.length === 0 ? (
            <p className="text-text-tertiary text-sm py-4">
              No managed devices are currently assigned to your account.
            </p>
          ) : (
            <div className="space-y-3">
              {assignedDevices.map((dev) => (
                <div
                  key={dev.id}
                  className="p-4 bg-dark-800 rounded-lg flex items-center justify-between gap-4"
                >
                  <div className="flex items-center gap-3">
                    <Laptop size={20} className="text-primary-400" />
                    <div>
                      <p className="text-text-primary font-mono text-sm">{dev.hostname}</p>
                      <p className="text-text-tertiary text-xs">
                        {dev.os} · Agent v{dev.agentVersion} · Last seen{' '}
                        {new Date(dev.lastSeenAt).toLocaleString()}
                      </p>
                    </div>
                  </div>
                  <Badge status={dev.status === 'ACTIVE' ? 'active' : 'inactive'}>
                    {dev.status}
                  </Badge>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card>
          <CardHeader
            title="Transparency & Privacy Notice"
            subtitle="What Veyonix collects on institution-owned devices"
            action={<Info size={18} className="text-text-tertiary" />}
          />
          <div className="space-y-2 text-sm text-text-secondary">
            <div className="flex items-start gap-2">
              <CheckCircle2 size={16} className="text-success-400 mt-0.5 shrink-0" />
              <p>
                <strong>Collected:</strong> Device identity, OS version, hardware health (CPU/RAM),
                and organization-configured policy enforcement events (with URL query parameters and
                tokens stripped automatically).
              </p>
            </div>
            <div className="flex items-start gap-2">
              <CheckCircle2 size={16} className="text-success-400 mt-0.5 shrink-0" />
              <p>
                <strong>Never Collected:</strong> Keystrokes, screenshots, webcam/microphone
                recordings, personal files, or decrypted TLS credentials.
              </p>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
