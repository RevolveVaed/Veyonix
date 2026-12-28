import React, { useEffect, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Shield, CheckCircle, AlertCircle, Loader2, MailCheck } from 'lucide-react';
import { APP_NAME, ApiError, apiRequest } from '../core/api/client';

export function VerifyEmail() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const initialToken = searchParams.get('token') ?? '';
  const autoSubmittedTokenRef = useRef<string | null>(null);

  const [token, setToken] = useState(initialToken);
  const [status, setStatus] = useState<'idle' | 'verifying' | 'success' | 'error'>(
    initialToken ? 'verifying' : 'idle',
  );
  const [message, setMessage] = useState('');

  const submitVerification = async (rawToken: string) => {
    const trimmed = rawToken.trim();
    if (!trimmed) {
      setStatus('error');
      setMessage('Please enter the verification token from your email.');
      return;
    }
    setStatus('verifying');
    setMessage('');
    try {
      await apiRequest('/api/v1/auth/verify-email', {
        method: 'POST',
        body: { token: trimmed },
        skipAuth: true,
        skipRefresh: true,
      });
      setStatus('success');
      setMessage('Your email address has been verified. You may now sign in.');
    } catch (err) {
      setStatus('error');
      setMessage(
        err instanceof ApiError
          ? err.message
          : 'Verification failed. The token may be invalid or expired.',
      );
    }
  };

  useEffect(() => {
    if (initialToken && autoSubmittedTokenRef.current !== initialToken) {
      autoSubmittedTokenRef.current = initialToken;
      // Scrub single-use token from URL bar/browser history to avoid Referer or shoulder-surfing leakage
      if (typeof window !== 'undefined' && typeof window.history?.replaceState === 'function') {
        window.history.replaceState(null, '', window.location.pathname);
      }
      void submitVerification(initialToken);
    }
  }, [initialToken]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void submitVerification(token);
  };

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 bg-slate-900 border border-slate-800 rounded-2xl mb-4 shadow-2xl">
            <Shield size={32} className="text-indigo-500" />
          </div>
          <h1 className="text-3xl font-bold text-white mb-2 tracking-tight">Verify Email</h1>
          <p className="text-slate-400 text-sm">
            Confirm your {APP_NAME} account email address before signing in
          </p>
        </div>

        <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-8 shadow-2xl space-y-5">
          {status === 'verifying' && (
            <div className="flex flex-col items-center py-6 gap-3" role="status" aria-live="polite">
              <Loader2 size={28} className="animate-spin text-indigo-400" />
              <p className="text-slate-300 text-sm">Verifying email token...</p>
            </div>
          )}

          {status === 'success' && (
            <div className="space-y-4">
              <div className="p-4 bg-emerald-500/10 border border-emerald-500/20 rounded-xl flex items-start gap-3">
                <CheckCircle size={20} className="text-emerald-400 mt-0.5 shrink-0" />
                <p className="text-emerald-300 text-sm font-medium">{message}</p>
              </div>
              <button
                type="button"
                onClick={() => navigate('/login')}
                className="w-full bg-indigo-500 hover:bg-indigo-600 text-white font-medium py-3 px-4 rounded-xl transition-colors"
              >
                Continue to Sign In
              </button>
            </div>
          )}

          {status === 'error' && (
            <div
              role="alert"
              className="p-4 bg-red-500/10 border border-red-500/20 rounded-xl flex items-start gap-3"
            >
              <AlertCircle size={20} className="text-red-400 mt-0.5 shrink-0" />
              <p className="text-red-300 text-sm font-medium">{message}</p>
            </div>
          )}

          {status !== 'success' && (
            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="verification-token"
                  className="block text-slate-300 text-sm font-medium mb-2"
                >
                  Verification Token
                </label>
                <div className="relative">
                  <MailCheck
                    size={18}
                    className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"
                  />
                  <input
                    id="verification-token"
                    type="text"
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                    placeholder="Paste verification token from email"
                    className="w-full pl-10 pr-4 py-3 bg-slate-950 border border-slate-800 text-white rounded-xl focus:outline-none focus:ring-2 focus:ring-indigo-500/50"
                    required
                  />
                </div>
              </div>
              <button
                type="submit"
                disabled={status === 'verifying'}
                className="w-full bg-indigo-500 hover:bg-indigo-600 text-white font-medium py-3 px-4 rounded-xl transition-colors disabled:opacity-50"
              >
                Verify Email Address
              </button>
              <div className="text-center pt-1">
                <button
                  type="button"
                  onClick={() => navigate('/login')}
                  className="text-sm text-indigo-400 hover:text-indigo-300"
                >
                  Return to Sign In
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
