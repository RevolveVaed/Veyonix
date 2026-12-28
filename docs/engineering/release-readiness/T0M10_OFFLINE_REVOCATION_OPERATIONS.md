# DEF-030 — Offline Revocation Observability & Operations Guide

- **Mission ID:** `VEYONIX-T0M.10`
- **Defect ID:** `DEF-030`
- **Implementation & Verification Status:** Implemented & Verified (Additive RLS Migration 15, Rust Agent Heartbeat Posture & Freshness States, Backend Observability & Org Freshness Policy APIs, E2E Suite)
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## 1. Fundamental Security vs. Availability Trade-Off (Honest Characterization)

An offline Windows endpoint cannot receive newly published `VEYONIX-TRUST-BUNDLE-V1` revocations until it regains network connectivity to the control plane. During that disconnected window, the endpoint continues enforcing its cryptographically verified Last-Known-Good (LKG) policy and trust state.

**Residual Risk Statement:** Offline revocation delay is an inherent distributed-systems constraint — **not** eliminated by observability. DEF-030 makes the exact revocation lag, staleness state, clock-rollback indicators, and reconnection convergence **explicitly visible and operationally manageable** without breaking legitimate multi-day/multi-week offline deployments with arbitrary hardcoded expiries.

---

## 2. Explicit Trust-Bundle State Distinctions

Both the Rust agent (`TrustFreshnessState`) and backend observability API (`TrustBundleObservabilityStatus`) strictly distinguish:

| State               | Meaning                                                                                                                       | LKG Enforcement Retained?             |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ------------------------------------- |
| `FRESH`             | Verified trust bundle within `expiresAt + clockSkewTolerance`                                                                 | **YES**                               |
| `AUTHENTIC_STALE`   | Verified authentic bundle past `expiresAt`, retained under offline grace (no arbitrary universal cutoff)                      | **YES** _(alert surfaced)_            |
| `EXPIRED_BY_POLICY` | Exceeded an **explicitly opted-in** organization `maxTrustBundleStalenessHours` policy with `enforceStaleBundleExpiry = true` | **NO** _(explicit org policy choice)_ |
| `INVALID`           | Signature verification failed, JSON malformed, or tampered cached bundle                                                      | **NO** _(fail-closed)_                |
| `REVOKED`           | Active issuer Trust Anchor or signing key revoked                                                                             | **NO** _(fail-closed)_                |
| `UNAVAILABLE`       | Trust Anchor provisioned, no signed trust bundle synced yet                                                                   | **NO** _(fail-closed until synced)_   |
| `UNPROVISIONED`     | No Trust Anchor configured or provisioned                                                                                     | **NO** _(fail-closed)_                |

---

## 3. Schema, Agent Telemetry & Admin API Contract

- **Strictly Additive RLS Migration 15:** `apps/backend/prisma/migrations/20261228160000_t0m10_offline_revocation_observability/migration.sql`
  - Adds nullable trust-posture columns on `devices`: `trustBundleVersion`, `trustBundleSyncedAt`, `trustBundleStatus`, `lastPolicySequence`, `clockRollbackDetectedAt`, `lastOfflineDurationSecs`, `lastReconnectedAt`.
  - Adds `organization_trust_policies` with `ENABLE` + `FORCE ROW LEVEL SECURITY` and least-privilege `veyonix_app` grants (`SELECT, INSERT, UPDATE`).
  - Adds additive `IdentityAuditAction` values: `TRUST_POLICY_UPDATED`, `DEVICE_CLOCK_ROLLBACK_ALERT`, `DEVICE_RECONNECTED_TRUST_SYNC`.
- **Privacy-Preserving Agent Heartbeat (`POST /api/v1/agent/heartbeat`):**
  - Sends optional redacted `trustPosture` (`bundleVersion`, `lastTrustSyncAt`, `trustBundleStatus`, `policySequence`, `offlineDurationSecs`, `clockRollbackDetected`, `reconnectedAfterOffline`, `revokedKeyCount`). Contains **zero** private keys, public keys, or policy configuration details.
  - Response returns `latestTrustBundleVersion` so reconnecting devices immediately detect missed bundle rotations.
- **Organization Controls & Fleet Observability APIs:**
  - `GET /api/v1/policies/trust/freshness-policy` (`policies.read`) — inspect org thresholds (`maxTrustBundleStalenessHours`, `offlineAlertThresholdHours`, `checkinExpectedIntervalMins`, `enforceStaleBundleExpiry`, `escalationSeverity`).
  - `PUT /api/v1/policies/trust/freshness-policy` (`policies.manage`) — configure org policy; records `TRUST_POLICY_UPDATED` audit log.
  - `GET /api/v1/policies/trust/observability` (`policies.read`) — fleet summary (`latestOrgBundleVersion`, counts per state, `revocationLagging`, `offlineAlertDevices`, `clockRollbackAlerts`) and per-device status strictly isolated by tenant RLS.

---

## 4. Operational Escalation Runbook

1. **Monitor `revocationLagging > 0` after any emergency key revocation (`POST /api/v1/policies/trust/keys/:keyId/revoke`).**
2. **Investigate `clockRollbackAlerts > 0`:** Indicates an endpoint clock jumped backward past `highestObservedIssuedAt`; anti-rollback floors remain intact via monotonic `bundleVersion`/`sequence`, but investigate host NTP / tampering.
3. **Prolonged Offline Endpoints (`offlineAlertDevices > 0`):** Escalate per org `escalationSeverity` (`INFO` / `WARNING` / `CRITICAL`). Only enable `enforceStaleBundleExpiry = true` for high-security organizations willing to halt LKG acceptance after prolonged disconnection.
4. **Reconnection Convergence:** Reconnecting devices skip intermediate trust bundle versions safely (e.g., `v1 -> v3 -> v4`), applying accumulated key revocations atomically before syncing new policy envelopes, and emit `DEVICE_RECONNECTED_TRUST_SYNC`.
