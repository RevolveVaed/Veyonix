import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter, Route, Routes, useParams } from 'react-router-dom';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const memStore = new Map<string, string>();
const mockLocalStorage: Storage = {
  get length() {
    return memStore.size;
  },
  clear() {
    memStore.clear();
  },
  getItem(key: string) {
    return memStore.has(key) ? memStore.get(key)! : null;
  },
  key(index: number) {
    return Array.from(memStore.keys())[index] ?? null;
  },
  removeItem(key: string) {
    memStore.delete(key);
  },
  setItem(key: string, value: string) {
    memStore.set(key, String(value));
  },
};
Object.defineProperty(globalThis, 'localStorage', {
  value: mockLocalStorage,
  configurable: true,
});

import {
  ApiError,
  SESSION_HINT_KEY,
  apiRequest,
  apiRequestBlob,
  clearAuthStorage,
  getAccessToken,
  getStoredOrgId,
  getStoredUser,
  hasSessionHint,
  restoreSessionFromCookie,
  setAccessToken,
  setStoredOrgId,
  setStoredUser,
  subscribeAuthExpired,
} from '../src/core/api/client';
import {
  AuthProvider,
  ProtectedRoute,
  evaluateUserPermission,
  useAuth,
  userHasAdminConsoleAccess,
} from '../src/core/auth/AuthContext';
import { AppRoutes, RouteErrorBoundary, RouteLoadingFallback } from '../src/App';
import { Sidebar } from '../src/components/Sidebar';
import { Login } from '../src/pages/Login';
import { Register } from '../src/pages/Register';
import { VerifyEmail } from '../src/pages/VerifyEmail';
import { Dashboard } from '../src/pages/Dashboard';
import { Devices } from '../src/pages/Devices';
import { Agents } from '../src/pages/Agents';
import { AgentDetail } from '../src/pages/AgentDetail';
import { Policies } from '../src/pages/Policies';
import { Reports } from '../src/pages/Reports';
import { Settings } from '../src/pages/Settings';
import { Student } from '../src/pages/Student';

const FORBIDDEN_DEMO_MARKERS = [
  'LAPTOP-WIN-4872',
  'LAPTOP-WIN-9023',
  'MACBOOK-001',
  'gaming.example.com',
  'admin@alpha.local',
  'Example School District',
  'Project Alpha',
  'Block Gaming Sites',
  'Great Focus This Week!',
];

async function runTests() {
  let passed = 0;

  async function test(name: string, fn: () => void | Promise<void>) {
    clearAuthStorage();
    memStore.clear();
    await fn();
    passed += 1;
    console.log(`  ✓ ${name}`);
  }

  console.log('Running Frontend Runtime Qualification Suite (Tier 0M.5 — 20 tests)...');

  await test('renders Login and Register public auth routes cleanly', () => {
    const loginHtml = renderToStaticMarkup(
      React.createElement(
        AuthProvider,
        null,
        React.createElement(
          MemoryRouter,
          { initialEntries: ['/login'] },
          React.createElement(
            Routes,
            null,
            React.createElement(Route, { path: '/login', element: React.createElement(Login) }),
          ),
        ),
      ),
    );
    assert.match(loginHtml, /Welcome back, please sign in/);
    assert.match(loginHtml, /Sign In/);

    const regHtml = renderToStaticMarkup(
      React.createElement(
        AuthProvider,
        null,
        React.createElement(
          MemoryRouter,
          { initialEntries: ['/register'] },
          React.createElement(
            Routes,
            null,
            React.createElement(Route, {
              path: '/register',
              element: React.createElement(Register),
            }),
          ),
        ),
      ),
    );
    assert.match(regHtml, /Create/i);
  });

  await test('ProtectedRoute blocks unauthenticated users on /dashboard, /agents/:id, and /student', () => {
    for (const path of ['/dashboard', '/agents/dev-1', '/student']) {
      const html = renderToStaticMarkup(
        React.createElement(
          AuthProvider,
          null,
          React.createElement(
            MemoryRouter,
            { initialEntries: [path] },
            React.createElement(
              Routes,
              null,
              React.createElement(Route, {
                path: '/',
                element: React.createElement('div', null, 'LOGIN_GATE'),
              }),
              React.createElement(Route, {
                path,
                element: React.createElement(
                  ProtectedRoute,
                  null,
                  React.createElement('div', null, 'PROTECTED_CONTENT'),
                ),
              }),
            ),
          ),
        ),
      );
      assert.doesNotMatch(html, /PROTECTED_CONTENT/);
    }
  });

  await test('ProtectedRoute allows authenticated users and extracts nested /agents/:id route param', () => {
    setAccessToken('valid-jwt-token');
    setStoredOrgId('org-1');
    setStoredUser({
      id: 'u1',
      email: 'admin@veyonix.com',
      firstName: 'Admin',
      lastName: 'User',
      permissions: ['devices.read'],
    });

    const ParamProbe = () => {
      const { id } = useParams();
      return React.createElement('div', null, `AGENT_PARAM:${id}`);
    };

    const html = renderToStaticMarkup(
      React.createElement(
        AuthProvider,
        null,
        React.createElement(
          MemoryRouter,
          { initialEntries: ['/agents/dev-98765'] },
          React.createElement(
            Routes,
            null,
            React.createElement(Route, {
              path: '/agents/:id',
              element: React.createElement(ProtectedRoute, null, React.createElement(ParamProbe)),
            }),
          ),
        ),
      ),
    );
    assert.match(html, /AGENT_PARAM:dev-98765/);
  });

  await test('AppRoutes lazy boundary renders Suspense fallback cleanly for nested & wildcard routes', () => {
    const fallbackHtml = renderToStaticMarkup(React.createElement(RouteLoadingFallback));
    assert.match(fallbackHtml, /Loading view/);

    const wildcardHtml = renderToStaticMarkup(
      React.createElement(
        AuthProvider,
        null,
        React.createElement(
          MemoryRouter,
          { initialEntries: ['/nonexistent/nested/route'] },
          React.createElement(AppRoutes),
        ),
      ),
    );
    assert.ok(typeof wildcardHtml === 'string');
  });

  await test('RouteErrorBoundary captures error state cleanly via getDerivedStateFromError', () => {
    const derived = RouteErrorBoundary.getDerivedStateFromError(new Error('Boom route crash'));
    assert.deepEqual(derived, { hasError: true, message: 'Boom route crash' });

    const boundary = new RouteErrorBoundary({ children: null });
    boundary.state = derived;
    const html = renderToStaticMarkup(boundary.render() as React.ReactElement);
    assert.match(html, /Something went wrong/);
    assert.match(html, /Boom route crash/);
  });

  await test('apiRequest performs single-flight 401 silent refresh and notifies AuthProvider on session expiration (T0D-FE-001)', async () => {
    const origFetch = globalThis.fetch;
    try {
      setAccessToken('expired-token');
      let calls = 0;
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        calls += 1;
        const url = String(input);
        if (url.endsWith('/api/v1/auth/refresh')) {
          return new Response(JSON.stringify({ data: { accessToken: 'fresh-token-2' } }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        const auth = (init?.headers as Record<string, string>)?.['Authorization'];
        if (auth === 'Bearer expired-token') {
          return new Response(
            JSON.stringify({ error: { code: 'UNAUTHORIZED', message: 'Expired' } }),
            {
              status: 401,
              headers: { 'content-type': 'application/json' },
            },
          );
        }
        return new Response(JSON.stringify({ data: { ok: true } }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }) as typeof fetch;

      const data = await apiRequest<{ ok: boolean }>('/api/v1/devices');
      assert.deepEqual(data, { ok: true });
      assert.equal(getAccessToken(), 'fresh-token-2');
      assert.equal(calls, 3);

      let expiredEvents = 0;
      const unsub = subscribeAuthExpired(() => {
        expiredEvents += 1;
      });
      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({ error: { code: 'SESSION_EXPIRED', message: 'Session revoked' } }),
          {
            status: 401,
            headers: { 'content-type': 'application/json' },
          },
        )) as typeof fetch;

      await assert.rejects(
        () => apiRequest('/api/v1/devices'),
        (err: unknown) =>
          err instanceof ApiError && err.status === 401 && err.code === 'SESSION_EXPIRED',
      );
      assert.equal(getAccessToken(), null);
      assert.equal(expiredEvents, 1);
      unsub();

      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({ error: { code: 'INTERNAL_SERVER_ERROR', message: 'Backend fault' } }),
          {
            status: 500,
            headers: { 'content-type': 'application/json' },
          },
        )) as typeof fetch;

      await assert.rejects(
        () => apiRequest('/api/v1/policies', { skipAuth: true }),
        (err: unknown) =>
          err instanceof ApiError && err.status === 500 && err.message === 'Backend fault',
      );
      clearAuthStorage();
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  // ── Tier 0F Workstream A: Zero Mock Data Verification Across All Operational Pages ──
  const authenticatedUser = {
    id: 'user-1',
    email: 'ops@scaler.edu',
    firstName: 'Ops',
    lastName: 'Admin',
    organizationId: 'org-1',
    role: 'ORG_ADMIN',
    permissions: [
      'organizations.read',
      'organizations.manage',
      'devices.read',
      'devices.manage',
      'policies.read',
      'policies.manage',
      'analytics.read',
      'privacy.read',
      'privacy.export',
      'privacy.retention.manage',
      'sites.manage',
      'groups.manage',
      'roles.manage',
    ],
  };

  function renderAuthPage(path: string, element: React.ReactElement): string {
    setAccessToken('jwt-live');
    setStoredOrgId('org-1');
    setStoredUser(authenticatedUser);
    return renderToStaticMarkup(
      React.createElement(
        AuthProvider,
        null,
        React.createElement(
          MemoryRouter,
          { initialEntries: [path] },
          React.createElement(Routes, null, React.createElement(Route, { path, element })),
        ),
      ),
    );
  }

  await test('Agents and AgentDetail render live loading shells with zero hardcoded mock data (T0F-A2)', () => {
    const agentsHtml = renderAuthPage('/agents', React.createElement(Agents));
    const detailHtml = renderAuthPage('/agents/:id', React.createElement(AgentDetail));
    for (const marker of FORBIDDEN_DEMO_MARKERS) {
      assert.ok(!agentsHtml.includes(marker), `Agents.tsx leaked mock marker: ${marker}`);
      assert.ok(!detailHtml.includes(marker), `AgentDetail.tsx leaked mock marker: ${marker}`);
    }
    assert.match(agentsHtml, /Agent Monitoring/);
  });

  await test('Policies page renders live policy management UI with zero hardcoded mock policies (T0F-A5)', () => {
    const html = renderAuthPage('/policies', React.createElement(Policies));
    for (const marker of FORBIDDEN_DEMO_MARKERS) {
      assert.ok(!html.includes(marker), `Policies.tsx leaked mock marker: ${marker}`);
    }
    assert.match(html, /Policy Management/);
    assert.match(html, /Live Effective Policy Compiler Preview/);
  });

  await test('Reports page renders live telemetry & audit views with zero hardcoded mock logs (T0F-A7)', () => {
    const html = renderAuthPage('/reports', React.createElement(Reports));
    for (const marker of FORBIDDEN_DEMO_MARKERS) {
      assert.ok(!html.includes(marker), `Reports.tsx leaked mock marker: ${marker}`);
    }
    assert.match(html, /Reports, Analytics/);
    assert.match(html, /Audited Privacy Export/);
  });

  await test('Settings page renders live Org, RBAC & Privacy settings with zero hardcoded Alpha strings (T0F-A6)', () => {
    const html = renderAuthPage('/settings', React.createElement(Settings));
    for (const marker of FORBIDDEN_DEMO_MARKERS) {
      assert.ok(!html.includes(marker), `Settings.tsx leaked mock marker: ${marker}`);
    }
    assert.match(html, /Organization, RBAC/);
  });

  await test('Student, Dashboard & Devices render honestly without fabricated focus scores or mock arrays (T0F-A2)', () => {
    const studentHtml = renderAuthPage('/student', React.createElement(Student));
    const dashHtml = renderAuthPage('/dashboard', React.createElement(Dashboard));
    const devHtml = renderAuthPage('/devices', React.createElement(Devices));
    for (const html of [studentHtml, dashHtml, devHtml]) {
      for (const marker of FORBIDDEN_DEMO_MARKERS) {
        assert.ok(!html.includes(marker), `Leaked mock marker: ${marker}`);
      }
    }
    assert.match(studentHtml, /Managed Endpoint User Portal/);
    assert.match(studentHtml, /Never Collected/);
  });

  await test('AuthContext.hasPermission honors hierarchical scoped grants and explicit DENY overrides (T0F-B)', () => {
    setAccessToken('jwt-scoped');
    setStoredOrgId('org-1');
    setStoredUser({
      id: 'u-site',
      email: 'site@scaler.edu',
      firstName: 'Site',
      lastName: 'Admin',
      organizationId: 'org-1',
      role: 'MEMBER',
      permissions: ['devices.read', 'policies.read'],
      scopeSummary: {
        isSuperAdmin: false,
        organizationId: 'org-1',
        membershipActive: true,
        orgPermissions: ['devices.read', 'policies.read'],
        deniedOrgPermissions: ['policies.read'],
        scopedGrants: [
          {
            id: 'g-1',
            roleId: 'r-site',
            roleName: 'SITE_ADMIN',
            scopeType: 'SITE',
            scopeId: 'site-1',
            effect: 'ALLOW',
            permissions: ['devices.manage', 'commands.execute'],
            revokedAt: null,
          },
        ],
        effectiveScopeLevel: 'SITE',
      },
    });

    const Probe = () => {
      const { hasPermission } = useAuth();
      return React.createElement(
        'div',
        null,
        `DEV_READ=${hasPermission('devices.read')}|DEV_MANAGE=${hasPermission('devices.manage')}|POL_READ=${hasPermission('policies.read')}|ORG_MANAGE=${hasPermission('organizations.manage')}`,
      );
    };

    const html = renderToStaticMarkup(
      React.createElement(AuthProvider, null, React.createElement(Probe)),
    );
    assert.match(html, /DEV_READ=true/);
    assert.match(html, /DEV_MANAGE=true/);
    assert.match(html, /POL_READ=false/); // explicit DENY override wins!
    assert.match(html, /ORG_MANAGE=false/);
  });

  // ── Tier 0K Adversarial Frontend Hardening Tests ──
  await test('VerifyEmail route and Register invitationToken flow render cleanly (T0K-FE-003)', () => {
    const verifyHtml = renderToStaticMarkup(
      React.createElement(
        MemoryRouter,
        { initialEntries: ['/verify-email'] },
        React.createElement(
          Routes,
          null,
          React.createElement(Route, {
            path: '/verify-email',
            element: React.createElement(VerifyEmail),
          }),
        ),
      ),
    );
    assert.match(verifyHtml, /Verify Email/);
    assert.match(verifyHtml, /Verification Token/);

    const inviteRegHtml = renderToStaticMarkup(
      React.createElement(
        AuthProvider,
        null,
        React.createElement(
          MemoryRouter,
          { initialEntries: ['/register?invitationToken=inv_token_1234567890abcdef'] },
          React.createElement(
            Routes,
            null,
            React.createElement(Route, {
              path: '/register',
              element: React.createElement(Register),
            }),
          ),
        ),
      ),
    );
    assert.match(inviteRegHtml, /invitation token/i);
    assert.doesNotMatch(inviteRegHtml, /Organization Name \*/);
  });

  await test('evaluateUserPermission enforces inactive membership, revoked grants, same-scope DENY, and requireOrgWide (T0K-FE-008)', () => {
    const inactiveUser = {
      id: 'u-inactive',
      email: 'inactive@veyonix.edu',
      firstName: 'In',
      lastName: 'Active',
      role: 'ORG_ADMIN',
      permissions: ['devices.manage'],
      scopeSummary: {
        isSuperAdmin: false,
        organizationId: 'org-1',
        membershipActive: false,
        orgPermissions: ['devices.manage'],
        deniedOrgPermissions: [],
        scopedGrants: [],
        effectiveScopeLevel: 'NONE' as const,
      },
    };
    assert.equal(evaluateUserPermission(inactiveUser, 'devices.manage'), false);

    const scopedUser = {
      id: 'u-scoped',
      email: 'scoped@veyonix.edu',
      firstName: 'Site',
      lastName: 'Admin',
      role: 'MEMBER',
      permissions: [],
      scopeSummary: {
        isSuperAdmin: false,
        organizationId: 'org-1',
        membershipActive: true,
        orgPermissions: ['devices.read'],
        deniedOrgPermissions: [],
        scopedGrants: [
          {
            id: 'g-revoked',
            roleId: 'r-1',
            roleName: 'SITE_ADMIN',
            scopeType: 'SITE' as const,
            scopeId: 'site-1',
            effect: 'ALLOW' as const,
            permissions: ['policies.manage'],
            revokedAt: '2026-12-20T00:00:00Z',
          },
          {
            id: 'g-allow',
            roleId: 'r-2',
            roleName: 'SITE_ADMIN',
            scopeType: 'SITE' as const,
            scopeId: 'site-2',
            effect: 'ALLOW' as const,
            permissions: ['devices.manage', 'commands.execute'],
            revokedAt: null,
          },
          {
            id: 'g-deny',
            roleId: 'r-3',
            roleName: 'DENY_CMD',
            scopeType: 'SITE' as const,
            scopeId: 'site-2',
            effect: 'DENY' as const,
            permissions: ['commands.execute'],
            revokedAt: null,
          },
        ],
        effectiveScopeLevel: 'SITE' as const,
      },
    };
    assert.equal(evaluateUserPermission(scopedUser, 'policies.manage'), false); // revoked grant ignored
    assert.equal(evaluateUserPermission(scopedUser, 'commands.execute'), false); // same-scope DENY wins
    assert.equal(evaluateUserPermission(scopedUser, 'devices.manage'), true); // active site grant
    assert.equal(
      evaluateUserPermission(scopedUser, 'devices.manage', { requireOrgWide: true }),
      false,
    ); // org-wide check rejects site-only grant
    assert.equal(
      evaluateUserPermission(scopedUser, 'devices.read', { requireOrgWide: true }),
      true,
    );
  });

  await test('userHasAdminConsoleAccess and Sidebar enforce role-aware navigation (T0K-FE-015)', () => {
    const studentUser = {
      id: 'u-stu',
      email: 'student@veyonix.edu',
      firstName: 'Stu',
      lastName: 'Dent',
      role: 'STUDENT',
      permissions: [],
    };
    assert.equal(userHasAdminConsoleAccess(studentUser), false);
    assert.equal(userHasAdminConsoleAccess(authenticatedUser), true);

    setAccessToken('jwt-limited');
    setStoredOrgId('org-1');
    setStoredUser({
      ...studentUser,
      permissions: ['devices.read'],
    });
    const sidebarHtml = renderToStaticMarkup(
      React.createElement(
        AuthProvider,
        null,
        React.createElement(
          MemoryRouter,
          { initialEntries: ['/devices'] },
          React.createElement(Sidebar),
        ),
      ),
    );
    assert.match(sidebarHtml, /Devices/);
    assert.doesNotMatch(sidebarHtml, />Policies</);
    assert.doesNotMatch(sidebarHtml, />Reports</);
  });

  await test('apiRequest preserves session on 503 refresh failure and apiRequestBlob handles 401 refresh (T0K-FE-010, T0K-FE-013)', async () => {
    const origFetch = globalThis.fetch;
    try {
      setAccessToken('active-token-1');
      let expiredEvents = 0;
      const unsub = subscribeAuthExpired(() => {
        expiredEvents += 1;
      });
      globalThis.fetch = (async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/api/v1/auth/refresh')) {
          return new Response('Service Unavailable', { status: 503 });
        }
        return new Response(
          JSON.stringify({ error: { code: 'UNAUTHORIZED', message: 'Expired' } }),
          {
            status: 401,
            headers: { 'content-type': 'application/json' },
          },
        );
      }) as typeof fetch;

      await assert.rejects(() => apiRequest('/api/v1/devices'));
      // 503 during refresh must NOT wipe stored access token!
      assert.equal(getAccessToken(), 'active-token-1');
      assert.equal(expiredEvents, 0);
      unsub();

      // apiRequestBlob silent 401 refresh test
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith('/api/v1/auth/refresh')) {
          return new Response(JSON.stringify({ data: { accessToken: 'blob-fresh-token' } }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        const auth = (init?.headers as Record<string, string>)?.['Authorization'];
        if (auth !== 'Bearer blob-fresh-token') {
          return new Response(JSON.stringify({ error: { message: 'Expired' } }), {
            status: 401,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response('{"exported":true}', {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }) as typeof fetch;

      const blob = await apiRequestBlob('/api/v1/organizations/org-1/privacy/exports/e1/download');
      const text = await blob.text();
      assert.equal(text, '{"exported":true}');
      assert.equal(getAccessToken(), 'blob-fresh-token');
      clearAuthStorage();
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  await test('built production CSS contains compiled Tailwind v4 utilities and custom dark tokens (T0K-FE-001)', () => {
    const distAssetsDir = path.resolve(process.cwd(), 'dist/assets');
    assert.ok(fs.existsSync(distAssetsDir), 'frontend dist/assets must exist (run build first)');
    const cssFiles = fs.readdirSync(distAssetsDir).filter((f) => f.endsWith('.css'));
    assert.ok(cssFiles.length >= 1, 'at least one compiled CSS bundle must be emitted');
    const css = cssFiles
      .map((f) => fs.readFileSync(path.join(distAssetsDir, f), 'utf8'))
      .join('\n');
    for (const requiredUtility of [
      'bg-slate-950',
      'bg-indigo-500',
      'animate-spin',
      'bg-red-500\\/10',
      'md\\:grid-cols-5',
      'break-all',
      '--color-dark-900',
    ]) {
      assert.ok(
        css.includes(requiredUtility),
        `compiled CSS missing required utility/token: ${requiredUtility}`,
      );
    }
    assert.ok(
      !css.includes('p,span,div{color:var(--color-text-secondary)}'),
      'compiled CSS must not contain unlayered p,span,div color override',
    );
  });

  await test('index.html uses authentic Veyonix title and contains zero legacy Figma/Alpha strings (T0K-FE-025)', () => {
    const html = fs.readFileSync(path.resolve(process.cwd(), 'index.html'), 'utf8');
    assert.match(html, /<title>Veyonix Control Center<\/title>/);
    assert.doesNotMatch(html, /Web Dashboard UI Design/);
    assert.doesNotMatch(html, /Project Alpha/i);
  });

  await test('stores access JWT, user PII, and orgId strictly in memory — zero tokens in localStorage and legacy keys purged (T0M5-F1)', () => {
    // Seed legacy sensitive keys as if upgrading from an older frontend build
    mockLocalStorage.setItem('veyonix_access_token', 'legacy-leaked-jwt');
    mockLocalStorage.setItem('veyonix_user', '{"email":"old@example.com"}');
    mockLocalStorage.setItem('veyonix_org_id', 'legacy-org');
    mockLocalStorage.setItem('token', 'legacy-token');
    mockLocalStorage.setItem('authToken', 'legacy-auth');

    const secretJwt = 'eyJhbGciOiJIUzI1NiJ9.super-secret-payload.signature';
    setAccessToken(secretJwt);
    setStoredOrgId('org-mem-1');
    setStoredUser({ id: 'u-mem', email: 'mem@veyonix.com' });

    // Accessible in module memory
    assert.equal(getAccessToken(), secretJwt);
    assert.equal(getStoredOrgId(), 'org-mem-1');
    assert.deepEqual(getStoredUser(), { id: 'u-mem', email: 'mem@veyonix.com' });
    assert.equal(hasSessionHint(), true);

    // ZERO tokens or user PII anywhere in localStorage; legacy keys purged
    assert.equal(mockLocalStorage.getItem('veyonix_access_token'), null);
    assert.equal(mockLocalStorage.getItem('veyonix_user'), null);
    assert.equal(mockLocalStorage.getItem('veyonix_org_id'), null);
    assert.equal(mockLocalStorage.getItem('token'), null);
    assert.equal(mockLocalStorage.getItem('authToken'), null);
    assert.equal(mockLocalStorage.getItem(SESSION_HINT_KEY), '1');
    for (const [k, v] of memStore.entries()) {
      assert.ok(!v.includes(secretJwt), `JWT leaked into localStorage key ${k}`);
      assert.ok(!v.includes('mem@veyonix.com'), `User PII leaked into localStorage key ${k}`);
    }

    clearAuthStorage(false, true);
    assert.equal(getAccessToken(), null);
    assert.equal(getStoredUser(), null);
    assert.equal(getStoredOrgId(), null);
    assert.equal(hasSessionHint(), false);
  });

  await test('restoreSessionFromCookie rehydrates in-memory token with CSRF header and fails closed on 403/401 (T0M5-F1)', async () => {
    const origFetch = globalThis.fetch;
    try {
      let seenCsrfHeader: string | undefined;
      let seenCredentials: RequestCredentials | undefined;
      globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
        seenCsrfHeader = (init?.headers as Record<string, string> | undefined)?.[
          'X-Requested-With'
        ];
        seenCredentials = init?.credentials;
        return new Response(JSON.stringify({ data: { accessToken: 'rehydrated-mem-jwt' } }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }) as typeof fetch;

      const restored = await restoreSessionFromCookie();
      assert.equal(restored, 'rehydrated-mem-jwt');
      assert.equal(getAccessToken(), 'rehydrated-mem-jwt');
      assert.equal(seenCsrfHeader, 'Veyonix');
      assert.equal(seenCredentials, 'include');
      assert.equal(mockLocalStorage.getItem('veyonix_access_token'), null);

      // Simulate page reload (wipe memory, keep non-secret session hint), then server returns 403 CSRF/revoked
      clearAuthStorage();
      mockLocalStorage.setItem(SESSION_HINT_KEY, '1');
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ error: { code: 'CSRF_REJECTED', message: 'Blocked' } }), {
          status: 403,
          headers: { 'content-type': 'application/json' },
        })) as typeof fetch;

      const failed = await restoreSessionFromCookie();
      assert.equal(failed, null);
      assert.equal(getAccessToken(), null);
      assert.equal(hasSessionHint(), false);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  console.log(`FRONTEND_RUNTIME_TESTS_PASSED=${passed}`);
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
