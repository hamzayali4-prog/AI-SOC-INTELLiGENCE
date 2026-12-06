import React, { useEffect, useState } from 'react';
import { Shield, Lock, KeyRound, Building2, AlertCircle, CheckCircle2 } from 'lucide-react';
import { apiFetch, setAuthToken } from '../lib/api';
import type { AuthUser, Organization } from '../types/soc';

interface AuthGateProps {
  onAuthenticated: (user: AuthUser, organizations: Organization[]) => void;
}

export function AuthGate({ onAuthenticated }: AuthGateProps) {
  const [loadingStatus, setLoadingStatus] = useState(true);
  const [bootstrapRequired, setBootstrapRequired] = useState(false);
  const [envAdminConfigured, setEnvAdminConfigured] = useState(false);
  const [organizations, setOrganizations] = useState<Organization[]>([]);

  const [email, setEmail] = useState('admin@meridian-soc.local');
  const [fullName, setFullName] = useState('Chief Security Architect');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [orgId, setOrgId] = useState('org_meridian');
  const [mfaCode, setMfaCode] = useState('');
  const [mfaNeeded, setMfaNeeded] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<{
      bootstrapRequired: boolean;
      envAdminConfigured: boolean;
      organizations: Organization[];
    }>('/auth/status')
      .then((res) => {
        setBootstrapRequired(res.bootstrapRequired);
        setEnvAdminConfigured(res.envAdminConfigured);
        setOrganizations(res.organizations);
        if (res.organizations.length > 0) {
          setOrgId(res.organizations[0].id);
        }
        if (!res.bootstrapRequired && res.envAdminConfigured) {
          setEmail('admin@soc.local');
        }
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : 'Unable to reach platform authentication service.');
      })
      .finally(() => setLoadingStatus(false));
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (bootstrapRequired) {
      if (password.length < 10) {
        setError('Administrator password must be at least 10 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Password confirmation does not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const endpoint = bootstrapRequired ? '/auth/bootstrap' : '/auth/login';
      const body = bootstrapRequired
        ? { email, fullName, password, orgId }
        : { email, password, mfaCode: mfaNeeded ? mfaCode : undefined };

      const res = await apiFetch<{ token: string; user: AuthUser }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setAuthToken(res.token);
      const me = await apiFetch<{ user: AuthUser; organizations: Organization[] }>('/auth/me');
      onAuthenticated(me.user, me.organizations);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Authentication failed';
      if (msg.toLowerCase().includes('mfa')) {
        setMfaNeeded(true);
      }
      setError(msg);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#070D19] flex items-center justify-center p-6">
      <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-5 bg-white dark:bg-[#0D1627] border border-slate-200 dark:border-slate-800 rounded-2xl overflow-hidden shadow-xl">
        {/* Left architectural identity panel */}
        <div className="lg:col-span-2 bg-slate-900 dark:bg-[#091120] text-slate-100 p-8 flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-slate-800">
          <div>
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                <Shield className="w-5 h-5" />
              </div>
              <div>
                <div className="font-display font-semibold text-base tracking-tight text-white">AI SOC INTELLIGENCE</div>
                <div className="text-xs text-slate-400">On-Premises Enterprise Edition</div>
              </div>
            </div>

            <h1 className="mt-8 text-2xl font-display font-semibold tracking-tight text-white leading-snug">
              Intelligent Security Operations. AI-Powered Defense.
            </h1>
            <p className="mt-3 text-sm text-slate-400 leading-relaxed">
              Centralized threat detection, SIEM correlation, incident response, and evidence-grounded AI triage designed for company-owned infrastructure.
            </p>
          </div>

          <div className="mt-8 pt-6 border-t border-slate-800 space-y-2.5 text-xs text-slate-400">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>Scrypt credential hashing &amp; RBAC enforcement</span>
            </div>
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>Wazuh, Splunk &amp; Microsoft Sentinel connectors</span>
            </div>
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>In-memory Bearer session tokens &amp; audit logging</span>
            </div>
          </div>
        </div>

        {/* Right form panel */}
        <div className="lg:col-span-3 p-8">
          {loadingStatus ? (
            <div className="py-16 text-center text-sm text-slate-500 dark:text-slate-400">
              Checking platform security initialization state...
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <h2 className="text-lg font-display font-semibold text-slate-900 dark:text-slate-50">
                  {bootstrapRequired ? 'Initial Administrator Setup' : 'Sign In to Security Operations Console'}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  {bootstrapRequired
                    ? 'Claim the primary Administrator account for this on-premises deployment. This one-time setup locks immediately after completion.'
                    : envAdminConfigured
                      ? 'Environment administrator override is active (admin@soc.local) or sign in with your provisioned SOC analyst account.'
                      : 'Enter your provisioned organization email and password.'}
                </p>
              </div>

              {error && (
                <div className="p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800/70 text-xs text-red-700 dark:text-red-300 flex items-start gap-2">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              {bootstrapRequired && (
                <>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Primary Organization Tenant
                    </label>
                    <div className="relative">
                      <Building2 className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                      <select
                        value={orgId}
                        onChange={(e) => setOrgId(e.target.value)}
                        className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
                      >
                        {organizations.map((org) => (
                          <option key={org.id} value={org.id}>
                            {org.name} — {org.sector}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Administrator Full Name
                    </label>
                    <input
                      type="text"
                      required
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      className="w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
                    />
                  </div>
                </>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Work Email
                </label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@organization.local"
                  className="w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {bootstrapRequired ? 'Set Administrator Password (min. 10 characters)' : 'Password'}
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                  <input
                    type="password"
                    required
                    minLength={bootstrapRequired ? 10 : 1}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter secure password"
                    className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  />
                </div>
              </div>

              {bootstrapRequired && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Confirm Administrator Password
                  </label>
                  <div className="relative">
                    <KeyRound className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                    <input
                      type="password"
                      required
                      minLength={10}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter password"
                      className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
                    />
                  </div>
                </div>
              )}

              {mfaNeeded && !bootstrapRequired && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    6-Digit Authenticator Code (MFA)
                  </label>
                  <input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    required
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    placeholder="000000"
                    className="w-full px-3 py-2 text-sm font-mono tabular-nums rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-white font-medium text-sm transition-colors cursor-pointer"
              >
                {submitting
                  ? 'Authenticating...'
                  : bootstrapRequired
                    ? 'Claim Administrator & Launch Console'
                    : 'Sign In to Console'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
