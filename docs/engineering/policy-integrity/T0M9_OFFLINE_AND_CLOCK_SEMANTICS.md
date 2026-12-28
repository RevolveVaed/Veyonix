# Veyonix Offline Endpoint Behavior & Clock Semantics (DEF-024)

- **Mission:** `VEYONIX-T0M.9`

---

## 1. Separation of Clock-Independent vs Wall-Clock Guarantees

| Property                                              | Depends on Wall Clock? | Enforcement Mechanism                                                                        |
| ----------------------------------------------------- | ---------------------- | -------------------------------------------------------------------------------------------- |
| Policy envelope Ed25519 signature & hash              | **No**                 | Pure cryptographic verification over raw UTF-8 bytes                                         |
| Trust bundle Ed25519 signature & root continuity      | **No**                 | Pure cryptographic verification against persisted `TrustAnchorState`                         |
| Policy anti-replay (`sequence`) & authorized rollback | **No**                 | Durable monotonic `u64` in encrypted `StorageEngine` (`policy_replay_state`)                 |
| Trust bundle anti-rollback (`bundleVersion`)          | **No**                 | Durable monotonic `u64` in encrypted `StorageEngine` (`trust_anchor_state_v1`)               |
| Live trust bundle `issuedAt` / `expiresAt` freshness  | **Yes** (bounded)      | `clock_skew_tolerance_secs` (default `300s`, max `3600s`)                                    |
| Offline boot LKG restoration                          | **No hard expiry**     | Re-verifies crypto & monotonic floors; sets `stale_offline_grace = true` if past `expiresAt` |

**Core Anti-Rollback Rule:** Moving the endpoint system clock backward (by hours, days, or years to 1970/2020) **NEVER** enables acceptance of a lower `policy.sequence` or lower `bundleVersion`.

---

## 2. Explicit Scenarios & Deterministic Agent Behavior

1. **Multi-Week Offline Startup (Cached Signed Policy + Cached Signed Trust Bundle):**
   - At boot, before network authentication, the agent loads encrypted `TrustAnchorState`, re-verifies `active_bundle_raw_json` in `VerificationMode::OfflineBootRestore`, derives `PolicyTrustStore`, and re-verifies `latest_policy_envelope` against `policy_replay_state`.
   - If the cached trust bundle's `expiresAt` elapsed while the laptop was offline for weeks, the agent **preserves enforcement** of the authentic Last-Known-Good policy and emits a redacted `TRUST_BUNDLE_OFFLINE_STALE` warning event.
2. **Host Clock Skew (Within ±5 Minutes Default):**
   - Live sync accepts trust bundles whose `issuedAt` is up to `clock_skew_tolerance_secs` ahead of host UTC or whose `expiresAt` is up to `clock_skew_tolerance_secs` behind host UTC.
   - Live bundles outside tolerance are rejected fail-closed (`BundleNotYetValid` / `BundleExpired`) without mutating LKG.
3. **Clock Rollback or Invalid/Unset System Time (e.g., Dead CMOS Battery):**
   - Detected when `clock == Unavailable`, `now < 2025-01-01T00:00:00Z`, or `now + skew < highest_observed_issued_at`.
   - Emits a redacted `CLOCK_ROLLBACK_DETECTED` security event.
   - Monotonic `sequence` and `bundleVersion` floors remain strictly enforced; LKG enforcement is preserved.
4. **Delayed Key Rotation & Offline Reconnection:**
   - Upon reconnection (initial sync, periodic tick, or `policy.invalidated` WebSocket event), the agent fetches `GET /api/v1/agent/trust-bundle` **before** `GET /api/v1/agent/policy`.
   - Newly rotated policy signing keys and newly published revocations are applied atomically before verifying incoming policy envelopes.
5. **Revocation Not Yet Received by an Offline Endpoint (Explicit Trade-Off):**
   - **Trade-Off:** Preserving multi-week offline availability via stale-but-authentic LKG means an air-gapped or offline device continues enforcing its previously signed policy until it reconnects and receives a newer trust bundle revoking a compromised key.
   - **Why This Choice Is Deliberate:** Hard-failing offline endpoints after an arbitrary short TTL would silently strip website/app/USB/focus security controls from legitimate traveling devices or cause fleet-wide outages during control-plane maintenance. High-assurance environments can alert on `TRUST_BUNDLE_OFFLINE_STALE` telemetry events and enforce maximum offline windows via MDM compliance policies.
