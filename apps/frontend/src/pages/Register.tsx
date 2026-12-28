import React, { useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Shield, User, Mail, Lock, Building2, AlertCircle, CheckCircle } from 'lucide-react';
import { Button } from '../components/Button';
import { Card } from '../components/Card';
import { APP_NAME, ApiError } from '../core/api/client';
import { useAuth } from '../core/auth/AuthContext';

interface FormData {
  firstName: string;
  lastName: string;
  email: string;
  organizationName: string;
  productEdition: 'ENTERPRISE' | 'EDUCATION';
  invitationToken: string;
  password: string;
  confirmPassword: string;
}

interface FormErrors {
  firstName?: string;
  lastName?: string;
  email?: string;
  organizationName?: string;
  invitationToken?: string;
  password?: string;
  confirmPassword?: string;
  general?: string;
}

export function Register() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const initialInvite = searchParams.get('invitationToken') ?? '';
  const { register } = useAuth();
  const [formData, setFormData] = useState<FormData>({
    firstName: '',
    lastName: '',
    email: '',
    organizationName: '',
    productEdition: 'ENTERPRISE',
    invitationToken: initialInvite,
    password: '',
    confirmPassword: '',
  });
  const [errors, setErrors] = useState<FormErrors>({});
  const [isLoading, setIsLoading] = useState(false);
  const [verificationPendingEmail, setVerificationPendingEmail] = useState('');

  const isInviteMode = Boolean(formData.invitationToken.trim());

  const validateForm = (): boolean => {
    const newErrors: FormErrors = {};
    if (!formData.firstName.trim()) newErrors.firstName = 'First name is required';
    if (!formData.lastName.trim()) newErrors.lastName = 'Last name is required';
    if (!isInviteMode && !formData.organizationName.trim()) {
      newErrors.organizationName =
        'Organization name is required unless joining with an invitation token';
    }
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!formData.email.trim()) {
      newErrors.email = 'Email is required';
    } else if (!emailRegex.test(formData.email)) {
      newErrors.email = 'Invalid email format';
    }
    if (!formData.password) {
      newErrors.password = 'Password is required';
    } else if (formData.password.length < 12) {
      newErrors.password = 'Password must be at least 12 characters';
    }
    if (formData.password !== formData.confirmPassword) {
      newErrors.confirmPassword = 'Passwords do not match';
    }
    setErrors(newErrors);
    return Object.keys(newErrors).length === 0;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setVerificationPendingEmail('');
    setErrors({});
    if (!validateForm()) return;

    setIsLoading(true);
    try {
      await register({
        firstName: formData.firstName.trim(),
        lastName: formData.lastName.trim(),
        email: formData.email.trim(),
        password: formData.password,
        ...(isInviteMode
          ? { invitationToken: formData.invitationToken.trim() }
          : {
              organizationName: formData.organizationName.trim(),
              productEdition: formData.productEdition,
            }),
      });

      // T0K-FE-003: Backend requires email verification before login succeeds.
      // Show clear verification instructions + direct link to /verify-email.
      setVerificationPendingEmail(formData.email.trim());
    } catch (err) {
      setErrors({
        general:
          err instanceof ApiError
            ? err.message
            : 'Unable to reach the control plane. Please try again.',
      });
    } finally {
      setIsLoading(false);
    }
  };

  const handleChange = (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => {
    const { name, value } = e.target;
    setFormData((prev) => ({ ...prev, [name]: value }));
    if (errors[name as keyof FormErrors]) {
      setErrors((prev) => ({ ...prev, [name]: undefined }));
    }
  };

  return (
    <div className="min-h-screen bg-black flex items-center justify-center p-4">
      <div className="w-full max-w-2xl">
        <div className="text-center mb-8">
          <div className="flex items-center justify-center gap-3 mb-4">
            <div className="p-3 bg-primary-900/30 rounded-lg">
              <Shield size={32} className="text-primary-400" />
            </div>
          </div>
          <h1 className="text-text-primary mb-2">Create {APP_NAME} Account</h1>
          <p className="text-text-secondary">
            Provision your {APP_NAME} endpoint management workspace
          </p>
        </div>

        <Card>
          {verificationPendingEmail ? (
            <div className="space-y-4">
              <div className="p-4 bg-success-900/30 border border-success-700/50 rounded-lg flex items-start gap-3">
                <CheckCircle size={20} className="text-success-400 flex-shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <p className="text-success-300 font-medium">
                    Account created — email verification required
                  </p>
                  <p className="text-text-secondary text-sm">
                    We sent a verification link to <strong>{verificationPendingEmail}</strong>. You
                    must verify your email address before signing in.
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap gap-3">
                <Button variant="primary" size="md" onClick={() => navigate('/verify-email')}>
                  Enter Verification Token
                </Button>
                <Button variant="secondary" size="md" onClick={() => navigate('/login')}>
                  Go to Sign In
                </Button>
              </div>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-6">
              {errors.general && (
                <div
                  role="alert"
                  className="p-4 bg-error-900/30 border border-error-700/50 rounded-lg flex items-start gap-3"
                >
                  <AlertCircle size={20} className="text-error-400 flex-shrink-0 mt-0.5" />
                  <p className="text-error-300">{errors.general}</p>
                </div>
              )}

              {isInviteMode && (
                <div className="p-3 bg-indigo-500/10 border border-indigo-500/20 rounded-lg text-xs text-indigo-300">
                  Joining an existing organization via administrator invitation token.
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-text-secondary text-sm mb-2">First Name *</label>
                  <div className="relative">
                    <User
                      size={18}
                      className="absolute left-3 top-1/2 -translate-y-1/2 text-text-tertiary"
                    />
                    <input
                      type="text"
                      name="firstName"
                      value={formData.firstName}
                      onChange={handleChange}
                      className={`w-full bg-dark-800 border ${errors.firstName ? 'border-error-500' : 'border-dark-600'} rounded-md px-10 py-2.5 text-text-primary`}
                      placeholder="First name"
                    />
                  </div>
                  {errors.firstName && (
                    <p className="mt-1 text-sm text-error-400">{errors.firstName}</p>
                  )}
                </div>

                <div>
                  <label className="block text-text-secondary text-sm mb-2">Last Name *</label>
                  <div className="relative">
                    <User
                      size={18}
                      className="absolute left-3 top-1/2 -translate-y-1/2 text-text-tertiary"
                    />
                    <input
                      type="text"
                      name="lastName"
                      value={formData.lastName}
                      onChange={handleChange}
                      className={`w-full bg-dark-800 border ${errors.lastName ? 'border-error-500' : 'border-dark-600'} rounded-md px-10 py-2.5 text-text-primary`}
                      placeholder="Last name"
                    />
                  </div>
                  {errors.lastName && (
                    <p className="mt-1 text-sm text-error-400">{errors.lastName}</p>
                  )}
                </div>
              </div>

              {!isInviteMode && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-text-secondary text-sm mb-2">
                      Organization Name *
                    </label>
                    <div className="relative">
                      <Building2
                        size={18}
                        className="absolute left-3 top-1/2 -translate-y-1/2 text-text-tertiary"
                      />
                      <input
                        type="text"
                        name="organizationName"
                        value={formData.organizationName}
                        onChange={handleChange}
                        className={`w-full bg-dark-800 border ${errors.organizationName ? 'border-error-500' : 'border-dark-600'} rounded-md px-10 py-2.5 text-text-primary`}
                        placeholder="Organization or school name"
                      />
                    </div>
                    {errors.organizationName && (
                      <p className="mt-1 text-sm text-error-400">{errors.organizationName}</p>
                    )}
                  </div>

                  <div>
                    <label className="block text-text-secondary text-sm mb-2">
                      Product Edition *
                    </label>
                    <select
                      name="productEdition"
                      value={formData.productEdition}
                      onChange={handleChange}
                      className="w-full bg-dark-800 border border-dark-600 rounded-md px-3 py-2.5 text-text-primary"
                    >
                      <option value="ENTERPRISE">Enterprise</option>
                      <option value="EDUCATION">Education</option>
                    </select>
                  </div>
                </div>
              )}

              <div>
                <label className="block text-text-secondary text-sm mb-2">Email Address *</label>
                <div className="relative">
                  <Mail
                    size={18}
                    className="absolute left-3 top-1/2 -translate-y-1/2 text-text-tertiary"
                  />
                  <input
                    type="email"
                    name="email"
                    value={formData.email}
                    onChange={handleChange}
                    className={`w-full bg-dark-800 border ${errors.email ? 'border-error-500' : 'border-dark-600'} rounded-md px-10 py-2.5 text-text-primary`}
                    placeholder="admin@organization.com"
                  />
                </div>
                {errors.email && <p className="mt-1 text-sm text-error-400">{errors.email}</p>}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-text-secondary text-sm mb-2">Password *</label>
                  <div className="relative">
                    <Lock
                      size={18}
                      className="absolute left-3 top-1/2 -translate-y-1/2 text-text-tertiary"
                    />
                    <input
                      type="password"
                      name="password"
                      value={formData.password}
                      onChange={handleChange}
                      className={`w-full bg-dark-800 border ${errors.password ? 'border-error-500' : 'border-dark-600'} rounded-md px-10 py-2.5 text-text-primary`}
                      placeholder="••••••••••••"
                    />
                  </div>
                  {errors.password && (
                    <p className="mt-1 text-sm text-error-400">{errors.password}</p>
                  )}
                </div>

                <div>
                  <label className="block text-text-secondary text-sm mb-2">
                    Confirm Password *
                  </label>
                  <div className="relative">
                    <Lock
                      size={18}
                      className="absolute left-3 top-1/2 -translate-y-1/2 text-text-tertiary"
                    />
                    <input
                      type="password"
                      name="confirmPassword"
                      value={formData.confirmPassword}
                      onChange={handleChange}
                      className={`w-full bg-dark-800 border ${errors.confirmPassword ? 'border-error-500' : 'border-dark-600'} rounded-md px-10 py-2.5 text-text-primary`}
                      placeholder="••••••••••••"
                    />
                  </div>
                  {errors.confirmPassword && (
                    <p className="mt-1 text-sm text-error-400">{errors.confirmPassword}</p>
                  )}
                </div>
              </div>

              <Button
                type="submit"
                variant="primary"
                size="lg"
                className="w-full"
                disabled={isLoading}
              >
                {isLoading ? 'Creating Account...' : 'Create Account'}
              </Button>

              <div className="text-center">
                <p className="text-text-tertiary">
                  Already have an account?{' '}
                  <button
                    type="button"
                    onClick={() => navigate('/')}
                    className="text-primary-400 hover:text-primary-300 transition-colors"
                  >
                    Sign in here
                  </button>
                </p>
              </div>
            </form>
          )}
        </Card>
      </div>
    </div>
  );
}
