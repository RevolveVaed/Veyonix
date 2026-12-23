import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter, Route, Routes, useParams } from 'react-router-dom';
import assert from 'node:assert/strict';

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
  apiRequest,
  clearAuthStorage,
  getAccessToken,
  setAccessToken,
  setStoredOrgId,
  setStoredUser,
  subscribeAuthExpired,
} from '../src/core/api/client';
import { AuthProvider, ProtectedRoute, useAuth } from '../src/core/auth/AuthContext';
import { AppRoutes, RouteErrorBoundary, RouteLoadingFallback } from '../src/App';
import { Login } from '../src/pages/Login';
import { Register } from '../src/pages/Register';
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
    memStore.clear();
    await fn();
    passed += 1;
    console.log(`  ✓ ${name}`);
  }

  console.log('Running Frontend Runtime Qualification Suite (Tier 0F — 12 tests)...');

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

  console.log(`FRONTEND_RUNTIME_TESTS_PASSED=${passed}`);
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
