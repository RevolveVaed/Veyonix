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
- **Metrics** (existing `prom-client` registry, existing ops-authenticated `/metrics`): `veyonix_signing_operations_total{role,provider,outcome}`, `veyonix_signing_duration_seconds{role,provider}`, `veyonix_signing_provider_up{role,provider}`, `veyonix_signing_revocation_events_total{outcome}`, `veyonix_signing_reconciliation_total{trigger,outcome}`, `veyonix_signing_revocation_sync_staleness_seconds`. Labels are closed enumerations; error strings are mapped to a fixed code whitelist (`other` fallback). Never labelled: org/device/user/correlation ids, fingerprints, vendor strings, key refs.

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
