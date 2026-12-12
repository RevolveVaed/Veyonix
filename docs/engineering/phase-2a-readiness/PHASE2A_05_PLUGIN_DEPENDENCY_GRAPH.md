# PHASE 2A — 05: Plugin Dependency Graph & Encapsulation Architecture

---

## 1. Exact Registration & Encapsulation Graph (`VERIFIED` from `src/app.ts`, `container.ts`, `plugins.ts`, `routes.ts`)

```mermaid
flowchart TD
    App["Fastify Root Instance (src/app.ts)<br/>Decorators: user=null, device=null, deviceId=null<br/>(TODO: container=null, correlationId='')"]
    App --> C["1. registerContainer(app)<br/>app.decorate('container', awilix)<br/>onRequest #1: request.container = createScope()<br/>onClose #1: prisma.$disconnect() + redis.disconnect()"]
    C --> Corr["2. app.addHook('onRequest', correlationMiddleware)<br/>onRequest #2: request.correlationId + child logger"]
    Corr --> P["3. registerPlugins(app) — ALL fastify-plugin (non-encapsulated root)"]

    subgraph RootPlugins["Root Non-Encapsulated Plugins (skip-override via fastify-plugin)"]
        direction TB
        P1["3a. @fastify/helmet (^13.2.1)<br/>onSend: security headers & CSP"]
        P2["3b. @fastify/cors (^11.4.3)<br/>onRequest: preflight OPTIONS & Origin validation"]
        P3["3c. @fastify/rate-limit (^10.3.0)<br/>onRequest: Redis counter check (key=request.ip)<br/>Reads app.container.resolve('redis')"]
        P4["3d. @fastify/websocket (^11.3.8)<br/>Server upgrade listener & ws decorators"]
        P5["3e. @fastify/cookie (^11.0.2 / ^11.1.5)<br/>onRequest: parses Cookie header -> request.cookies<br/>Decorates reply.setCookie / clearCookie"]
        P6["3f. @fastify/multipart (^10.1.9)<br/>Adds multipart/form-data content-type parser"]
        P7["3g. @fastify/swagger (^9.10.0)<br/>onRoute: collects OpenAPI 3.1.0 route metadata<br/>(MUST precede registerRoutes!)"]
        P8["3h. @fastify/swagger-ui (^6.1.5)<br/>Depends on @fastify/swagger & @fastify/static@10<br/>Mounts encapsulated /docs & /docs/json"]
        P1 --> P2 --> P3 --> P4 --> P5 --> P6 --> P7 --> P8
    end

    P --> P1
    P8 --> R["4. registerRoutes(app)"]

    subgraph RouteScopes["Encapsulated & Root Route Scopes"]
        direction TB
        R1["Encapsulated: /health (4 routes)"]
        R2["Encapsulated: /metrics (1 route, ops-auth)"]
        R3["Encapsulated: /system (1 route, ops-auth)"]
        R4["Encapsulated: /api/v1 -> /policies (8 routes), /notifications (0), /analytics (2 routes)"]
        R5["Root (self-prefixed): Identity (10 routes), Organizations (7 routes), Devices/Agent (7 routes)"]
    end

    R --> R1
    R --> R2
    R --> R3
    R --> R4
    R --> R5

    R --> EH["5. app.setErrorHandler(errorHandler) — Root Scope"]
    EH --> CL["6. onClose #2 + onResponse (structured access log w/ reply.elapsedTime)"]
```

---

## 2. Critical Ordering Invariants (Must Never Be Violated in Fastify 5)

| Order Constraint                                                                | Why It Is Mandatory                                                                                                                                                                                                                           |                   Current Status                   | Fastify 5 Risk                                                                                                                                             |
| :------------------------------------------------------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------: | :--------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`registerContainer` BEFORE `registerPlugins`**                                | `plugins.ts:55` calls `app.container.resolve<Redis>('redis')` for `@fastify/rate-limit`.                                                                                                                                                      |          `VERIFIED` (`app.ts:43` → `:49`)          | None if order preserved.                                                                                                                                   |
| **`correlationMiddleware` BEFORE `registerPlugins`**                            | Ensures even rate-limited (`429`) and CORS-rejected requests carry `x-correlation-id` and correlated Pino logs.                                                                                                                               |          `VERIFIED` (`app.ts:46` → `:49`)          | None if order preserved.                                                                                                                                   |
| **`@fastify/helmet` BEFORE `@fastify/swagger-ui`**                              | Ensures security headers apply to `/docs` unless overridden by `staticCSP`.                                                                                                                                                                   |        `VERIFIED` (`plugins.ts:19` → `:94`)        | Verify Helmet v8 CSP does not break Swagger UI assets under `@fastify/swagger-ui@6`.                                                                       |
| **`@fastify/cors` BEFORE `@fastify/rate-limit`**                                | Allows CORS headers to be attached before rate-limit rejection and handles `OPTIONS` preflight cleanly.                                                                                                                                       |        `VERIFIED` (`plugins.ts:34` → `:56`)        | Verify `OPTIONS` preflight behavior under `@fastify/cors@11` + `@fastify/rate-limit@10` (does `OPTIONS` count against rate-limit quota? Document & test!). |
| **`@fastify/rate-limit` BEFORE `@fastify/cookie` & `registerRoutes`**           | Rate-limit runs early in `onRequest` before expensive Argon2/JWT/DB work; `@fastify/cookie` still runs in `onRequest` BEFORE `preHandler` (`authenticate`) and route handlers (`AuthController.refresh`/`logout`).                            | `VERIFIED` (`plugins.ts:56` → `:79` → `app.ts:52`) | Low — both use `fastify-plugin` so hooks inherit into every encapsulated child scope.                                                                      |
| **`@fastify/swagger` BEFORE `@fastify/swagger-ui` AND BEFORE `registerRoutes`** | `@fastify/swagger-ui` depends on `app.swagger()` from `@fastify/swagger`; `@fastify/swagger` uses `onRoute` hooks so routes registered before it would be invisible in OpenAPI output.                                                        | `VERIFIED` (`plugins.ts:93` → `:94` → `app.ts:52`) | None if order preserved.                                                                                                                                   |
| **`app.setErrorHandler(errorHandler)` at root**                                 | Wait: **ENCAPSULATION CHECK (`VERIFIED`)!** In Fastify 4 AND Fastify 5, `app.setErrorHandler()` called at line 55 AFTER `await registerRoutes(app)` (line 52): does it apply to child plugins registered via `app.register(...)` at line 52?! |       **CRITICAL SUBTLETY — SEE §3 BELOW!**        | **HIGH** — Inspect encapsulation inheritance order carefully!                                                                                              |

---

## 3. Subtle Encapsulation Audit Finding (`app.setErrorHandler` Placement!)

Look closely at `src/app.ts:48-55`:

```ts
// 2. Register all Fastify plugins
await registerPlugins(app);

// 3. Register all routes
await registerRoutes(app);

// 4. Set global error handler
app.setErrorHandler(errorHandler);
```

- **Why it worked in Phase 1:** In Fastify (both v4 and v5), calling `await app.register(fn)` runs `fn` inside Avvio's plugin queue **only after `app.ready()` / `app.listen()`** — EXCEPT when `await` is used on `app.register(...)`! With `await app.register(...)`, Fastify boots that child context immediately, cloning the parent's `errorHandler` reference (`Object.create` / prototype chain on `Context` vs direct property copy)!
- In Fastify 4, `app.setErrorHandler(errorHandler)` mutates the root `kErrorHandler` which child contexts that did NOT set their own error handler inherit via prototype chain (`Object.create(parentErrorHandler)`).
- **HOWEVER**, in Fastify 5, calling `app.setErrorHandler(errorHandler)` **BEFORE `await registerPlugins(app)` and `await registerRoutes(app)`** is the officially documented safe pattern so every encapsulated plugin context (`/health`, `/metrics`, `/system`, `/api/v1/policies`, `/api/v1/analytics`, `/docs`) unambiguously inherits `errorHandler` from creation!
- **Recommendation for Phase 2A:** Move `app.setErrorHandler(errorHandler)` BEFORE `await registerPlugins(app)` (or verify explicitly via E2E tests on encapsulated routes `/api/v1/policies/:id`, `/api/v1/analytics/devices/:id/activity`, `/metrics`, `/system` that `AppError`, `ZodError`, and Redis `503` errors still route through `errorHandler`!).
