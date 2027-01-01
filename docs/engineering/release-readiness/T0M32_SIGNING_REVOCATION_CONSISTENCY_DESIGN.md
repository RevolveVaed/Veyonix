# VEYONIX-T0M.32 — Signing Revocation Consistency & Failure Semantics (Design Note)

- **Baseline:** `main` @ `6d0c78658506e7142eea5d581d7dcdaf7249a3fcf7bd6db0c5f6e9fc02f50f5b` (T0M.31 / PR #17)
- **Release classification:** `NOT FOR PRODUCTION DEPLOYMENT` · `RG-09/11/13 = PENDING` · `RG-18 = BLOCKED`
- **Scope:** backend signing reliability only. No vendor HSM, no production keys, no schema change.

## 1. Phase 0 findings that shape the design

| #   | Finding (from code, not docs)                                                                                                                                                                                                                                                                                                                  | Consequence                                                                                                                                                                                                                                        |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| F1  | The signing provider is **process-global** (one env-configured `POLICY_SIGNING` key and one `TRUST_ANCHOR` key per deployment), but `policy_trust_keys` is **organization-scoped** (`@@unique([organizationId, keyId])`, RLS `veyonix_rls_org_match`). `publishBundle` auto-seeds the platform signer's keyId into each org's inventory.       | A trust-key row is an org's _trust decision_ about a platform key, not the platform key itself.                                                                                                                                                    |
| F2  | T0M.31 `TrustLifecycleController.revokeKey` called `policySigningService.revokeKeyId(keyId)` when the revoked keyId equalled the active signer. That flips the **global** provider.                                                                                                                                                            | **Cross-tenant DoS:** an org admin with `policies.manage` can revoke the seeded platform keyId in their org and disable signing for every org on that replica. It also only affected the replica that handled the request (the multi-replica gap). |
| F3  | `policy_trust_keys` is RLS-isolated per org; the runtime role has no cross-org read path.                                                                                                                                                                                                                                                      | A replica cannot safely "enumerate all revoked keys" at startup without inventing a privilege escalation. Verification must be **org-scoped and lazy**.                                                                                            |
| F4  | `audit_logs.action` is a PostgreSQL enum (`IdentityAuditAction`) with `TRUST_KEY_REVOKED/ROTATED/BUNDLE_PUBLISHED` but **no** signing-lifecycle values.                                                                                                                                                                                        | New lifecycle audit actions need an enum migration → **stop-and-propose** (§8). Existing in-transaction audit of admin key operations is preserved.                                                                                                |
| F5  | `publishBundle` upserts with caller-supplied `status`, so it can flip a `REVOKED` key back to `ACTIVE` (only `rotateKey` blocked reuse). `publishBundle` can also mark keys `REVOKED` via `revokedRootKeyIds/revokedPolicyKeyIds` (a second revocation path). `revokeKey` on an already-revoked key overwrote the original `revokedAt`/reason. | `REVOKED` must be terminal in the DB; every path that produces a revocation must emit propagation.                                                                                                                                                 |
| F6  | Rollback Tx 2 checked revocation with a plain read, not serialized with the revoker (which holds `trust-bundle:<org>`).                                                                                                                                                                                                                        | Add the `trust-bundle:<org>` advisory lock to rollback Tx 2 so the check is linearizable against revocation commit.                                                                                                                                |
| F7  | Prometheus registry (`prom-client`, `metrics.registry.ts`) and ops-auth-protected `GET /metrics` already exist. `ioredis` pub/sub pattern exists in `websocket/gateway.ts`.                                                                                                                                                                    | Reuse; no new dependency.                                                                                                                                                                                                                          |

## 2. Key-state semantics

| Status    | Meaning                                                              | Effect on signing                             | Effect on replica revocation state       |
| --------- | -------------------------------------------------------------------- | --------------------------------------------- | ---------------------------------------- |
| `ACTIVE`  | Trusted for new signatures                                           | Allowed                                       | none                                     |
| `NEXT`    | Staged for future rotation                                           | Allowed (not the active signer until rotated) | none                                     |
| `RETIRED` | No longer used for new signing; still verifiable for prior envelopes | **Not** a revocation; does not block signing  | **never latches**                        |
| `REVOKED` | Compromise/withdrawal; terminal                                      | Signing for that organization is refused      | **latches** (only after DB confirmation) |

Only `REVOKED` ever changes replica signing behaviour.

## 3. Authority and consistency model

1. **PostgreSQL is the only authority.** The in-process registry is a cache that can only be populated from a DB row read (or from the transaction that just committed the revocation). Redis carries a _hint_ to go read the DB.
2. **Scope = (organizationId, role, keyId).** Revocation by org A never affects org B, even when the keyId string is identical (F1/F2). Platform-wide key compromise remains an operator action (provider key rotation / `*_REVOKED_KEY_IDS` + redeploy); it is explicitly out of scope and documented as a limitation.
3. **Latch is permanent for the process lifetime.** `REVOKED` is terminal in the DB (F5 fix). An event or a later DB read can never un-revoke. A restart rebuilds state lazily from the DB.

### Guarantees (exactly two tiers)

| Tier                       | Paths                                                                 | Guarantee                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| -------------------------- | --------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **G1 — Linearizable**      | `rollbackPolicy` Tx 2, trust `publishBundle/rotateKey/revokeKey` Tx 2 | Both the revoker and the committer hold `pg_advisory_xact_lock(trust-bundle:<org>)` while their authoritative check/write runs. A signed artifact is committed only if, under that lock, the DB shows the signing key not `REVOKED` for that org. A revocation that commits first always wins; a signature produced earlier is discarded (409/503).                                                                                                                                                                                                       |
| **G2 — Bounded staleness** | `getPolicy`, `fetchPolicy` (agent delivery; no commit point)          | A replica signs for org X only if it established, within `SIGNING_REVOCATION_MAX_STALENESS_MS` (default 15 000 ms), from the DB that the key is not `REVOKED` for X. After signing, the latch is re-read and the response is withheld if a revocation arrived meanwhile. **Worst case** after the revoking transaction commits: a replica that missed the notification can still return envelopes for at most `MAX_STALENESS + signing latency`. Pub/Sub normally closes this to well under a second. Devices independently enforce the new trust bundle. |

We do **not** claim instantaneous global revocation.

## 4. Event contract (`SigningRevocationEventV1`)

```
{ v: 1, eventId: uuid, organizationId: uuid, role: 'POLICY_SIGNING'|'TRUST_ANCHOR',
  keyId: ^[A-Za-z0-9._-]{1,128}$, keyFingerprint: 64 hex, createdAt: ISO-8601 }
```

Strict (unknown fields rejected), ≤ 2 KiB, channel `<REDIS_KEY_PREFIX>signing:revocation:v1`. No key material, signatures, payloads, credentials or vendor errors. The DB has no monotonic key version, so ordering is not relied upon: events are **hints**, and safety comes from the DB re-read (an out-of-order, duplicate, replayed or forged event can only trigger a read; it can never latch a key the DB does not show `REVOKED`, nor un-latch one).

Receiver pipeline: size cap → JSON → strict schema → `eventId` dedupe (bounded LRU) → authoritative org-scoped read (`RLS`, single row) → compare status `REVOKED` **and** fingerprint → latch. Outcomes are counted (`applied`, `duplicate`, `already_revoked`, `not_revoked_in_db`, `fingerprint_mismatch`, `unknown_org`, `malformed`, `db_error`, …).

## 5. Publication, reconciliation and failure policy

- **Publish only after commit.** Events are built from the committed row inside the post-commit path; a rolled-back revocation never publishes. The committing replica applies the latch locally first (it just committed), then publishes best-effort. Publish failure never undoes the commit and is surfaced as `revocationPropagation: 'LOCAL_ONLY_RECONCILIATION_PENDING'`; audit/metrics record `publish_failed`.
- **Startup reconciliation.** A new replica starts with empty freshness, so the first signing request per org performs the authoritative read (lazy, RLS-safe; no global enumeration).
- **Reconnect reconciliation.** Any subscriber `close/end/reconnect` bumps a global freshness epoch → every org re-verifies from the DB before its next signature. Lost messages therefore cannot persist beyond one reconnect or `MAX_STALENESS`.
- **No background loops.** Lazy verification subsumes periodic reconciliation; the only long-lived resource is one dedicated subscriber connection, closed in `onClose`.

| Condition                                | Behaviour                                                                                                                                                                                                 |
| ---------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Redis down at startup / disconnected     | Sync state `DEGRADED(REDIS_UNAVAILABLE)`; `/health/ready` → 503 (when signing is configured). Signing **continues only while G2 freshness can be satisfied from the DB**.                                 |
| PostgreSQL down, freshness expired       | Signing **refused** (`SIGNING_REVOCATION_STATE_UNVERIFIED`, surfaced as the existing 503 `POLICY_SIGNING_UNAVAILABLE` / `TRUST_BUNDLE_SIGNING_UNAVAILABLE`). Never assumed current.                       |
| Malformed / unsupported-version event    | Dropped, counted, no state change.                                                                                                                                                                        |
| Event verification hits a DB error       | Org freshness invalidated + recorded as an **unresolved failure** → readiness degraded until that org re-verifies successfully.                                                                           |
| Provider local state cannot be updated   | Latch is in the registry, independent of provider internals; signing for that org is still refused.                                                                                                       |
| Shutdown during event handling / signing | `close()` stops the subscriber, drains in-flight handlers with a bounded wait, removes all listeners; in-flight signing is cancelled through the existing `AbortSignal` chain and the provider `close()`. |

Readiness is `DISABLED` (signing unconfigured → not mandatory), `INITIALIZING`, `HEALTHY`, or `DEGRADED`; `/health/live` stays dependency-free.

## 6. Tenant-isolation analysis

- Latch key includes `organizationId`; an event for org B can never affect org A (test).
- The DB read runs in `withOrgContextForOrg` (RLS). No cross-org query exists anywhere in the feature.
- An event naming an unknown/inactive org is rejected (`unknown_org`).
- Removing the global `revokeKeyId` call from the org-scoped revoke path closes F2.

## 7. Audit & metrics design

- **Persisted audit:** existing in-transaction `TRUST_KEY_REVOKED / TRUST_KEY_ROTATED / TRUST_BUNDLE_PUBLISHED` records are unchanged (atomic with the state change). They do not claim propagation success.
- **Lifecycle events** (provider init/degradation, propagation outcome, reconciliation outcome, failure classification) are emitted through a `SigningAuditEmitter` as fixed-schema, redacted structured records (stable `event` codes, org id only where applicable, correlation id, bounded error code) via the existing Pino pipeline. Persisting them to `audit_logs` requires the enum extension in §8 and is **PENDING**.
- **Metrics** (existing `prom-client` registry, existing ops-authenticated `/metrics`): `veyonix_signing_operations_total{role,provider,outcome,error_code}`, `veyonix_signing_duration_seconds{role,provider}`, `veyonix_signing_provider_up{role,provider}`, `veyonix_signing_revocation_events_total{outcome}`, `veyonix_signing_reconciliation_total{trigger,outcome}`, `veyonix_signing_revocation_subscriber_transitions_total{transition}`, `veyonix_signing_revocation_sync_staleness_seconds`. Labels are closed enumerations; error strings are mapped to a fixed code whitelist (`other` fallback). Never labelled: org/device/user/correlation ids, fingerprints, vendor strings, key refs, or Redis URLs/credentials.

## 8. Stop-and-propose: persisted lifecycle audit actions (NOT implemented)

`IdentityAuditAction` lacks values for signing lifecycle events. Proposed additive migration (no table change, no data rewrite):

```sql
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'SIGNING_PROVIDER_INITIALIZED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'SIGNING_PROVIDER_DEGRADED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'SIGNING_REVOCATION_PROPAGATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'SIGNING_REVOCATION_RECONCILED';
```

plus the matching Prisma enum lines. Risks: enum values cannot be used in the transaction that adds them; platform-level (org-less) events have `organizationId IS NULL` and must go through the existing append-only unauthenticated-writer path. Requires owner approval because it touches `schema.prisma` and migrations (protected). Reusing `TRUST_KEY_REVOKED` with a discriminator was rejected: it would corrupt existing counts/semantics.

## 9. Unresolved ambiguity (decisions taken, flagged for owner)

1. **Org-scoped vs platform-wide revoke** — chosen org-scoped (F2). Owners wanting a platform-wide revoke need a separate platform-admin control plane (not present).
2. **Re-revoking an already revoked key** now returns `409 TRUST_KEY_ALREADY_REVOKED` (preserves original `revokedAt`/reason). API-visible change.
3. **`publishBundle` can no longer reactivate a `REVOKED` key** (`409 REVOKED_KEY_REUSE_PROHIBITED`). API-visible hardening.
4. `GLOBAL`-scope trust bundles have no organization and are not covered by the per-org registry (no live path produces them).

## 10. T0M.32.1 — Supervised Redis Subscriber Startup Recovery & Reconnection

### 10.1 Original startup recovery failure mode (verified in `ioredis@5.11.1`)

In the initial T0M.32 implementation of `createRedisRevocationPubSub()`, the dedicated subscriber used `lazyConnect: true` and inherited `redisConfig`'s `retryStrategy` and default `autoResubscribe: true`, then executed `await sub.connect(); await sub.subscribe(channel); hadConnectedOnce = true;`. Inspection of pinned `ioredis@5.11.1` (`built/Redis.js` and `built/redis/event_handler.js`) confirmed four failure modes:

1. **Startup outage wedge (primary defect):** When Redis refused connections at startup (`ECONNREFUSED`/`ETIMEDOUT`), `sub.connect()` rejected on the first `close` event before `sub.subscribe(channel)` or `hadConnectedOnce = true` executed. `SigningRevocationCoordinator.start()` caught the rejection and left `subscriberConnected = false`. When `ioredis` later connected and emitted `ready`, `readyListener` saw `hadConnectedOnce === false`, flipped `hadConnectedOnce = true`, and **returned without calling `sub.subscribe(channel)` or `handlers.onReconnect()`** — wedging the replica permanently in `DEGRADED` (`/health/ready = 503`) with zero Pub/Sub subscription until process restart.
2. **Terminal `end` status wedge:** Connector errors (`Redis.js:137-142`) or non-numeric `retryStrategy` results transition `ioredis` to terminal `status === 'end'`, after which `ioredis` never schedules another reconnect.
3. **Post-connect `SUBSCRIBE` failure wedge:** If TCP `connect()` succeeded (`status === 'ready'`) and `SUBSCRIBE <channel>` failed (timeout, transient ACL reload), the client remained `'ready'` without a subscription and never reconnected or retried.
4. **False readiness & duplicate resubscribe:** `isSubscriberReady()` checked `subscriber.status === 'ready'` (TCP/INFO readiness) rather than active channel subscription completion, and `ioredis` `autoResubscribe: true` could race with manual `readyListener` `subscribe()` calls.

### 10.2 Selected retry ownership model

**Application-managed supervised client recreation** is the single authoritative retry owner:

- Every dedicated subscriber client created by `createRedisRevocationPubSub()` explicitly overrides:
  - `lazyConnect: true`
  - `retryStrategy: () => null` (disables competing `ioredis` internal reconnect timers)
  - `reconnectOnError: () => false` (disables `ioredis` error-triggered reconnects)
  - `autoResubscribe: false` (disables unawaited implicit resubscribe in `readyHandler`)
  - `enableOfflineQueue: false` (prevents hung offline commands during disconnect)
  - `maxRetriesPerRequest: 1`
- Each attempt creates at most one fresh client bound to a monotonic `activeGeneration` token, runs `connect()` and explicit `SUBSCRIBE <channel>` inside a single-flight lock (`attemptInFlight`) with a bounded attempt timeout (`attemptTimeoutMs`), and uses bounded exponential backoff with 25% jitter (`DEFAULT_SUBSCRIBER_RETRY_BASE_MS = 250`, `DEFAULT_SUBSCRIBER_RETRY_MAX_MS = 15000`).
- Duplicate `ready`, `close`, or `end` events from active or torn-down clients cannot trigger duplicate subscriptions, duplicate disconnect notifications, or overlapping retry timers.
- Shared `publisher` is owned by `container.ts` and is never closed by the subscriber adapter.

### 10.3 Subscriber lifecycle state machine

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> CONNECTING: "start() -> subscribe()"
    CONNECTING --> SUBSCRIBING: "connect() ready (same generation)"
    CONNECTING --> RETRY_SCHEDULED: "connect error or timeout (teardown client)"
    SUBSCRIBING --> SUBSCRIBED: "SUBSCRIBE channel OK & status ready"
    SUBSCRIBING --> RETRY_SCHEDULED: "SUBSCRIBE error/timeout/close (teardown client)"
    SUBSCRIBED --> RETRY_SCHEDULED: "socket close/end (teardown, onDisconnect once)"
    RETRY_SCHEDULED --> CONNECTING: "bounded exp-backoff + jitter timer fires"
    IDLE --> CLOSED: "close()"
    CONNECTING --> CLOSED: "close() cancels attempt & disconnects"
    SUBSCRIBING --> CLOSED: "close() cancels attempt & disconnects"
    SUBSCRIBED --> CLOSED: "close() bounded unsubscribe + quit + disconnect"
    RETRY_SCHEDULED --> CLOSED: "close() clears timer (shutdown_cancelled)"
    CLOSED --> [*]
```

### 10.4 Recovery, readiness & shutdown semantics

- **Initial startup outage recovery:** Attempt 1 fails within bounded `attemptTimeoutMs`, tears down the failed client, schedules a background backoff timer (`RETRY_SCHEDULED`), and rejects initial `subscribe()`. `SigningRevocationCoordinator.start()` catches cleanly, keeps the API alive (`/health/live = 200`), sets `status = 'DEGRADED'` (`/health/ready = 503`), bumps `freshnessEpoch`, and continues serving PostgreSQL-backed G2 bounded-staleness signing. When Redis becomes reachable, a background retry creates a fresh client, completes `connect()` and `SUBSCRIBE <channel>`, transitions to `SUBSCRIBED`, resets backoff to `0`, and invokes `onReconnect()`.
- **Established connection loss recovery:** `close`/`end` on the active generation tears down the client, emits `disconnected` once, invokes `onDisconnect()` once (setting `subscriberConnected = false`, bumping `freshnessEpoch`, clearing `freshnessCache`, and degrading `/health/ready` to `503`), and schedules bounded backoff retries. Subsequent recovery completes `connect()` + `SUBSCRIBE <channel>` before calling `onReconnect()`, bumping `freshnessEpoch` again and restoring `/health/ready` to `200` (assuming `unresolvedFailureOrgs.size === 0`).
- **Readiness reflects actual subscription:** `isSubscriberReady()` returns `true` **only** when `!closed && state === 'SUBSCRIBED' && activeClient !== null && activeClient.status === 'ready'`. Additionally, `SigningRevocationCoordinator.handleSubscriberReconnect()` verifies `this.pubSub.isSubscriberReady()` before marking `subscriberConnected = true` and deduplicates repeated recovery callbacks.
- **Shutdown & retry cancellation:** `close()` transitions terminally to `CLOSED`, increments `activeGeneration`, clears pending retry and attempt timers, aborts any in-flight connect/subscribe immediately, emits `shutdown_cancelled` when recovery or an attempt was active, detaches all listeners, performs a bounded `unsubscribe + quit` only when `status === 'ready'`, disconnects the dedicated subscriber without touching the shared publisher, and drains in-flight event tasks within `SHUTDOWN_DRAIN_TIMEOUT_MS`.

### 10.5 Verification evidence & remaining limitations

- **Unit suite (`T0M321RedisSubscriberSupervisor.test.ts`):** Verifies backoff/jitter bounds & overflow safety, single-owner `ioredis` options, duplicate `ready`/`close`/`end` handling, `SUBSCRIBE` failure teardown & recovery, terminal `end` state recreation, concurrent `subscribe()` idempotency, spurious `onReconnect()` rejection, credential/URL redaction, bounded `veyonix_signing_revocation_subscriber_transitions_total` labels, and shutdown during both pending retries and hung connects.
- **Real Redis verification:**
  - Verified locally against a live `/usr/bin/redis-server` v8.0.6 process (startup while stopped → bounded 6 ms startup `DEGRADED` → `redis-server` started → automatic recovery without restart, verified via `PUBSUB NUMSUB = 1`, epoch bump, and real revocation latch → `redis-server` killed with `SIGTERM` → `DEGRADED` → `redis-server` restarted → automatic re-subscribe & second revocation delivery).
  - Verified in hosted CI (`SigningRevocationRedisRecovery.e2e.test.ts`) across both `PostgreSQL 17 + Redis 7` and `PostgreSQL 18 + Redis 8` using real `ioredis@5.11.1`, real PostgreSQL RLS (`withOrgContextForOrg`), real Redis 7/8 via a controllable TCP proxy, and live Fastify `/health/live` + `/health/ready` routes.
- **Known limitations (unchanged):** We do **not** claim zero-downtime or instantaneous global revocation propagation. While Redis is unavailable or reconnecting, G2 bounded-staleness PostgreSQL verification (`SIGNING_REVOCATION_MAX_STALENESS_MS`, default 15 000 ms) remains the active consistency ceiling, and PostgreSQL unavailability beyond staleness continues to fail closed (`503 SIGNING_REVOCATION_STATE_UNVERIFIED`). Release classification remains `NOT FOR PRODUCTION DEPLOYMENT` (`RG-09/11/13 = PENDING`, `RG-18 = BLOCKED`).
