# PHASE 2A — 02: JSON Schema, Zod & OpenAPI 3.1 Validation Forensics

**Audit Scope:** All 40 mounted HTTP routes across 9 route modules, `src/app.ts` AJV configuration, `src/config/swagger.ts`, and all Zod DTOs across `src/modules/**`.

---

## 1. Architectural Separation: Zod vs. Fastify AJV vs. OpenAPI 3.1 (`VERIFIED`)

A critical finding of this forensic audit is how validation and serialization are split in the current codebase:

| Layer                                                          | Technology                                                                                            | Where Used Today                                                                                                   | Active on Routes                                                                                    |
| :------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------- |
| **Request Input Validation** (`body`, `params`, `querystring`) | **Zod (`zod@3.25.76`)**                                                                               | Explicitly called inside every V2 controller (`*.parse(request.body / params / query)`)                            | **33 of 40 routes** (all Identity, Organizations, Devices/Agent, Policies, Analytics routes)        |
| **Fastify AJV Request Validation**                             | `@fastify/ajv-compiler` (`3.6.0` → `4.0.9` in Fastify 5)                                              | Configured globally in `src/app.ts:23-29` (`removeAdditional: 'all'`, `coerceTypes: 'array'`, `useDefaults: true`) | **0 of 40 routes** define `schema.body`, `schema.params`, `schema.querystring`, or `schema.headers` |
| **Fastify Response Serialization**                             | `@fastify/fast-json-stringify-compiler` (`4.3.0` → `5.0.0`, `fast-json-stringify@7`)                  | Defined ONLY on `GET /health/live` and `GET /health/startup` (`schema.response.200`)                               | **2 of 40 routes** (`health/presentation/routes/index.ts:21-29, 88-96`)                             |
| **OpenAPI Specification Metadata**                             | `@fastify/swagger` (`8.15.0` → `9.10.0`) configured as `openapi: '3.1.0'` (`src/config/swagger.ts:9`) | Route metadata (`tags`, `summary`, `description`, `security`, plus broken `produces` on `/metrics`)                | **40 of 40 routes**                                                                                 |

> **Implication:** Because zero mounted routes currently pass `body`/`params`/`querystring` schemas to Fastify's AJV compiler, Fastify 5's stricter AJV `format` changes (e.g., `date-time` timezone enforcement) and removal of Fastify 4 shorthand request schemas have **low blast radius on runtime request parsing** — **EXCEPT** where `@fastify/swagger@9` inspects route `schema` objects during OpenAPI 3.1.0 spec assembly, and on the 2 routes that define `schema.response`.

---

## 2. Concrete Schema & OpenAPI Findings

### Finding SCH-01 (`CRITICAL` / `DEFINITELY INCOMPATIBLE` — `VERIFIED`)

- **Location:** `apps/backend/src/modules/metrics/presentation/routes/index.ts:27-32`
- **Observed Code:**
  ```ts
  schema: {
    tags: ['System'],
    summary: 'Prometheus metrics',
    description: 'Exposes Prometheus-compatible metrics for authorized operators/scrapers.',
    produces: ['text/plain'],
  }
  ```
- **Analysis:** `produces` is a **Swagger 2.0** keyword that does NOT exist in **OpenAPI 3.0/3.1** (configured at `src/config/swagger.ts:9` as `openapi: '3.1.0'`). In `@fastify/swagger@9` + Fastify 5, unknown keywords in route `schema` fail OpenAPI 3.1.0 schema generation or AJV strict mode.
- **Impact:** `GET /docs/json` or `app.ready()` may throw or emit an invalid OpenAPI 3.1.0 document.
- **Recommendation:** Remove `produces: ['text/plain']`. Do NOT attach a JSON `response.200` schema that would force `fast-json-stringify` to JSON-quote Prometheus plain-text output; document the media type cleanly in `description` or verify `@fastify/swagger@9` OpenAPI 3 `response: { 200: { description: 'Prometheus metrics (text/plain)', type: 'string' } }` does not alter `Content-Type: text/plain; version=0.0.4; charset=utf-8` or quote the payload.
- **Verification Method:** Runtime E2E check asserting `GET /docs/json` returns `200` with `openapi: '3.1.0'` AND `GET /metrics` returns `200` with `content-type: text/plain; version=0.0.4; charset=utf-8` and unquoted Prometheus metric lines (`# HELP veyonix_...`).

### Finding SCH-02 (`LOW` / `VERIFIED` — `AgentAuth` Undeclared Security Scheme)

- **Location:** `apps/backend/src/modules/analytics/presentation/routes/index.ts:40` vs `apps/backend/src/config/swagger.ts:59-70`
- **Observed Code:** `analytics/presentation/routes/index.ts:40` declares `security: [{ AgentAuth: [] }]`, while `src/config/swagger.ts:59-70` only defines `BearerAuth` and `ApiKeyAuth` in `components.securitySchemes`.
- **Impact:** OpenAPI 3.1.0 validators flag dangling `securitySchemes` reference `AgentAuth`.
- **Recommendation:** Either define `AgentAuth` (`type: 'http', scheme: 'bearer', bearerFormat: 'JWT'`) in `swagger.ts:components.securitySchemes` or reference `BearerAuth` consistently across all device-authenticated routes (`/api/v1/agent/heartbeat`, `/api/v1/policies/device/current`, `/api/v1/analytics/telemetry`).

### Finding SCH-03 (`LOW` / `VERIFIED` — Response Schemas on `/health/live` and `/health/startup`)

- **Location:** `apps/backend/src/modules/health/presentation/routes/index.ts:21-29` and `88-96`
- **Observed Code:**
  ```ts
  response: {
    200: {
      type: 'object',
      properties: {
        status: { type: 'string' },
        timestamp: { type: 'string' },
      },
    },
  }
  ```
- **Analysis:** Standard JSON Schema Draft-07 / OpenAPI 3.1.0 object schema (`type: 'object'`, explicit `properties`, no shorthand, no `nullable`, no `format: 'date-time'`, no `$ref`).
- **Fastify 5 Compatibility:** **Class A (Compatible)** with `fast-json-stringify@7` (`@fastify/fast-json-stringify-compiler@5`). Note that `/health/startup` returns `503` without a `response.503` schema — Fastify falls back to `JSON.stringify`, which remains compatible.

### Finding SCH-04 (`MEDIUM` / `INFERRED` — Interaction Between `ajv.customOptions` and Future JSON Schemas)

- **Location:** `apps/backend/src/app.ts:23-29`
- **Observed Code:**
  ```ts
  ajv: {
    customOptions: {
      removeAdditional: 'all',
      coerceTypes: 'array',
      useDefaults: true,
    },
  }
  ```
- **Analysis:**
  - Currently inactive on V2 routes because V2 routes rely exclusively on Zod (and Zod strips unknown keys by default via `.parse()`).
  - If any route later adds a Fastify JSON `body` schema without `properties`, `removeAdditional: 'all'` will silently strip EVERY property from `request.body` BEFORE Zod runs!
  - Therefore, during Phase 2A we must **NOT** mix partial JSON `body` schemas with Zod parsing on the same route.

### Finding SCH-05 (`MEDIUM` / `VERIFIED` — OpenAPI Spec Coverage & Swagger Metadata Drift)

- **Location:** `src/config/swagger.ts:25-26, 46-49, 53, 81`
- **Observed Drift:**
  - Line 26 says `Auth endpoints: 10 requests / 60s per IP`, whereas `config/index.ts:40` defaults `RATE_LIMIT_AUTH_WINDOW_MS` to `900000` (15 minutes).
  - Line 47 says `license: { name: 'Proprietary' }` — do **NOT** edit `LICENSE` file; flag OpenAPI metadata text for user review separately.
  - Line 53 sets `servers[0].url = ${env.APP_BASE_URL}/api/v1`, whereas routes mounted on `app` already include `/api/v1/...` prefixes (causing double `/api/v1/api/v1` in Swagger UI "Try it out"!).
  - Zero V2 routes expose request/response schemas in OpenAPI yet (only Zod in controllers). Do NOT replace Zod with JSON Schema during Phase 2A; keep Zod untouched as mandated.

---

## 3. Shared Schema & Zod Inventory (`VERIFIED`)

| Zod Schema File                                                                    | Schemas Defined                                                                                                                                                | Used By                                 | Fastify 5 Impact                                                              |
| :--------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------- | :---------------------------------------------------------------------------- |
| `src/modules/identity/application/dtos/auth.dto.ts`                                | `RegisterUserSchema`, `LoginUserSchema`, `RefreshTokenSchema`, `RequestPasswordResetSchema`, `ResetPasswordSchema`, `VerifyEmailSchema`, `RevokeSessionSchema` | `AuthController`                        | None (pure Zod, `ZodError` → `422` via `error-handler.ts:50`)                 |
| `src/modules/organizations/application/dtos/organization.dto.ts`                   | `CreateOrganizationSchema`, `UpdateOrganizationSchema`, `InviteUserSchema`, `CreateInvitationSchema`, `AssignRoleSchema`, `ListMembersSchema`                  | `OrganizationsController`               | None (pure Zod)                                                               |
| `src/modules/organizations/presentation/controllers/OrganizationsController.ts:22` | `OrgIdParamSchema`                                                                                                                                             | `OrganizationsController`               | None (pure Zod)                                                               |
| `src/modules/devices/presentation/controllers/AdminDevicesController.ts:14-21`     | `OrgParamsSchema`, `DeviceParamsSchema`, `GenerateTokenBodySchema`, `AssignDeviceBodySchema`                                                                   | `AdminDevicesController`                | None (pure Zod)                                                               |
| `src/modules/devices/presentation/controllers/AgentApiController.ts:14-31`         | `AgentEnrollSchema`, `AgentAuthSchema`                                                                                                                         | `AgentApiController`                    | None (pure Zod)                                                               |
| `src/modules/policies/presentation/controllers/AdminPolicyController.ts:20-48`     | `PolicyIdParamsSchema`, `CreatePolicyBodySchema`, `UpdatePolicyBodySchema`, `CreatePolicyVersionBodySchema`, `AssignPolicyBodySchema`                          | `AdminPolicyController`                 | None (pure Zod)                                                               |
| `src/modules/analytics/application/commands/LogTelemetry.command.ts:4-23`          | `logTelemetrySchema`                                                                                                                                           | `AnalyticsController.log`               | None (pure Zod; note controller sends `204` with non-empty body — see API-03) |
| `src/modules/analytics/presentation/controllers/analytics.controller.ts:13-16`     | `DeviceActivityParamsSchema`, `DeviceActivityQuerySchema`                                                                                                      | `AnalyticsController.getDeviceActivity` | None (pure Zod)                                                               |
| `src/modules/devices/application/dtos/device.dto.ts`                               | Legacy/unit-use-case schemas (`GenerateEnrollmentTokenSchema`, etc.)                                                                                           | Unit tests only                         | None                                                                          |
| `src/modules/policies/application/dtos/policy.dto.ts`                              | Legacy/unit-use-case schemas (`CreatePolicySchema`, etc.)                                                                                                      | Unit use-cases only                     | None                                                                          |

**Shared `$ref` / `$id` / `addSchema()` Check:** `VERIFIED` — Zero calls to `app.addSchema()`, zero `$ref`, zero `$id`, zero `nullable`, zero `oneOf`/`anyOf`/`allOf`, zero `date-time` AJV formats exist anywhere in `apps/backend/src`.

See `PHASE2A_03_ROUTE_SCHEMA_MATRIX.csv` for the complete 40-route mapping.
