# VEYONIX-T0M.8 — Signed Policy Delivery, Integrity Verification & Offline Security Report

- **Mission ID:** `VEYONIX-T0M.8`
- **Date:** `2026-12-28` (`Asia/Kolkata`, UTC+05:30)
- **Target Repository:** `RevolveVaed/Veyonix` (`sha256` object format)
- **Base Branch / Starting SHA:** `main` @ `f8b495fb5249013d028b147247670f8769974f04cbcdd6cd92d0e941a32c3607`
- **Working Branch:** `feat/policy-integrity-hardening`
- **Protocol Specification:** `docs/engineering/policy-integrity/T0M8_SIGNED_POLICY_PROTOCOL.md`
- **Shared Cross-Language Test Vectors:** `docs/engineering/policy-integrity/test-vectors/policy-envelope-v1.vectors.json`
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`** _(automated tests and compilation do not constitute production readiness or native Windows runtime qualification)_

---

## 1. Original Vulnerability & Threat Model

Prior to T0M.8, Veyonix endpoint policy delivery trusted transport authentication (TLS + Ed25519-minted device JWT) and unsigned JSON blobs:

1. **Unsigned Policy API Responses:** `GET /api/v1/agent/policy` (`AgentApiController.getPolicy`) and `GET /api/v1/policies/device/current` (`AgentPolicyController.fetchPolicy`) emitted unsigned JSON (`{ version, hash, compiledAt, modules }` / `{ id, deviceId, version, policyHash, configuration }`). A compromised TLS proxy, API edge, or poisoned Redis cache entry could alter rules without cryptographic detection.
2. **Missing Tenant Boundary on Redis Policy Reads:** `AgentApiController.getPolicy` and `AgentPolicyController.fetchPolicy` called `redisPolicyCache.getCompiledPolicy(deviceId)` without passing `device.organizationId`, bypassing the cache's defense-in-depth cross-organization check.
3. **Unauthenticated Empty Policy Fallback:** When no compiled policy existed, `AgentApiController.getPolicy` returned `{ version: 0, hash: "empty", modules: {} }` without cryptographic authentication.
4. **Unauthenticated Rust Ingestion & Locale-Dependent Hash Drift:** `PolicySyncer::fetch_latest()` forwarded raw JSON directly into `PolicyStore::load_from_json()` after minimal structural validation (`version: u64`, `configuration: Object`). In addition, `AdminPolicyController.ts` and `worker-runtime.ts` sorted JSON keys via `a.localeCompare(b)` while Rust sorted by Unicode/UTF-8 codepoint order, risking hash divergence on mixed-case keys.
5. **Unauthenticated Offline Boot Cache & Replay/Rollback Exposure:** `orchestrator.rs` persisted raw `{ version, configuration }` under `namespaces::POLICIES / "latest_policy"` and restored it at boot without verifying an Ed25519 signature, device/organization audience, or monotonic sequence floor.
6. **Misleading `REFRESH_POLICY` C2 Reporting:** `Command::RefreshPolicy` previously reported `"SUCCEEDED"` even when policy sync failed.

---

## 2. Before / After Trust Flow

### Before T0M.8

```text
PostgreSQL / Redis (unverified cache read)
  -> AgentApiController (unsigned JSON, hash='empty' fallback)
  -> HTTPS + Device JWT (transport-only trust)
  -> Rust PolicySyncer (normalizes unsigned data.modules)
  -> PolicyStore::load_from_json (schema check only)
  -> Sled cache ("latest_policy" unsigned JSON) -> Offline boot (unsigned restore)
```

### After T0M.8

```text
PostgreSQL (Device RLS) / Redis (organizationId-verified read)
  -> Cross-tenant organizationId guard
  -> Isolated PolicySigningService (Ed25519, VEYONIX-POLICY-ENVELOPE-V1; HTTP 503 fail-closed if unavailable/revoked)
  -> HTTPS + Device JWT + SignedPolicyEnvelope (`data.envelope`)
  -> Rust PolicySyncer (rejects unsigned responses & duplicate JSON keys)
  -> 9-Step Verify-Before-Parse Verifier (formatVersion -> signingDomain -> pinned non-revoked PolicyTrustStore -> Ed25519 over raw payload UTF-8 bytes -> duplicate-key scan & schema -> SHA-256 policyHash -> org/device audience -> sequence replay floor & authorized rollback)
  -> PolicyStore::load_verified_envelope (atomic; zero state mutation on error)
  -> Sled cache ("latest_policy_envelope" + "policy_replay_state", flushed)
  -> Offline boot: re-verifies Ed25519 envelope + replay floor BEFORE PolicyStore / EnforcementEngine
  -> Failure: preserves last-known-good store, hash, disk cache & enforcement + records redacted PolicySecurityEvent + reports honest failure
```

---

## 3. Signed Envelope Specification Summary

Full normative specification: `docs/engineering/policy-integrity/T0M8_SIGNED_POLICY_PROTOCOL.md`.

- **Domain Separator:** `VEYONIX-POLICY-ENVELOPE-V1` (26 ASCII bytes — strictly distinct from `veyonix-auth-v1` and `VEYONIX-UPDATE-MANIFEST-V1`).
- **Format Version:** `1` (`u32`).
- **Deterministic Signing Message (Identical in TypeScript and Rust):**
  ```text
  b"VEYONIX-POLICY-ENVELOPE-V1"
  || uint32_be(formatVersion)
  || uint32_be(len(keyId_utf8))    || keyId_utf8
  || uint32_be(len(payload_utf8))  || payload_utf8
  ```
- **Verify-Before-Parse:** `envelope.payload` is carried as an exact canonical UTF-8 JSON string and authenticated by Ed25519 **before** JSON parsing. Both TypeScript and Rust reject duplicate JSON keys (including `\uXXXX`-escaped duplicates) and unknown fields.
- **Canonical Configuration Hash:** Both languages serialize `configuration` with locale-independent codepoint-sorted keys (`a < b ? -1 : a > b ? 1 : 0` / Rust `sort_by_key`) and verify `SHA-256(canonicalJson(configuration)) == payload.policyHash`.

---

## 4. Key Lifecycle & Rotation Model

- **Strict Trust Domain Separation:** Policy-signing keys are isolated in `POLICY_SIGNING_*` (backend) and `[policy]` `trusted_keys` / `revoked_key_ids` (agent). They are never shared with device Ed25519 keys or release-signing keys.
- **Fail-Closed Posture:**
  - Agent default (`agent.default.toml`) ships with empty `policy.trusted_keys = {}` and `revoked_key_ids = []` — fails closed until operators pin trusted public keys.
  - Backend refuses to fall back to unsigned delivery; missing or revoked signing keys return HTTP `503 Service Unavailable` (`POLICY_SIGNING_UNAVAILABLE`).
  - Production/staging env validation rejects partial key config, multiple conflicting key sources, revoked active key IDs, test-only key IDs (`test-*`, `*-test-*`), and RFC 8032 test seeds.
- **Key Rotation:** Pin `key-v2` public key alongside `key-v1` on endpoints -> switch active backend key to `key-v2` -> endpoints verify new `key-v2` envelopes seamlessly -> add `key-v1` to `revoked_key_ids` (revocation strictly overrides `trusted_keys`).
- **Zero Committed Production Keys:** All test fixtures use RFC 8032 Section 7.1 test seeds clearly labeled `TEST_ONLY_RFC8032_VECTORS_NEVER_USE_IN_PRODUCTION`.

---

## 5. Backend Changes

- `packages/shared-types/src/policy-envelope.ts` & `packages/shared-types/src/index.ts`: Shared `SignedPolicyEnvelope`, `PolicyEnvelopePayload`, `PolicyRollbackAuthorization`, `PolicyAudienceScope`, and constants.
- `apps/backend/src/modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto.ts`: Cross-language canonical JSON serializer, SHA-256 config hasher, length-prefixed signing message builder, strict RFC 8259 duplicate-key scanner, Ed25519 private key parser (64-char hex seed / PKCS#8 PEM / symlink-safe file loader), envelope signer, and full 9-step verifier.
- `apps/backend/src/modules/policies/infrastructure/crypto/PolicySigningService.ts`: Isolated DI-injected signing service with `toJSON`/`util.inspect.custom` private-key redaction, `PolicySigningUnavailableError` (HTTP `503`), key rotation, and revocation.
- `apps/backend/src/config/index.ts` & `apps/backend/.env.example`: Validated `POLICY_SIGNING_*` configuration with production/staging fail-closed guards.
- `apps/backend/src/bootstrap/container.ts`: Singleton DI wiring for `policySigningService` (logs only safe public `keyId` and `keyFingerprint`).
- `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts` & `apps/backend/src/modules/policies/presentation/controllers/AgentPolicyController.ts`: Fail-closed `503` when signing unavailable, organization-scoped Redis cache reads, explicit cross-tenant organization guard (`403`), and signed `envelope` emission on every policy response.
- `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts` & `apps/backend/src/workers/worker-runtime.ts`: Unified on locale-independent `canonicalJsonStringify`.

---

## 6. Rust Agent Changes

- `apps/agent/crates/config/src/lib.rs` & `apps/agent/config/agent.default.toml`: Added `PolicyConfig.trusted_keys` and `PolicyConfig.revoked_key_ids` (empty fail-closed default).
- `apps/agent/crates/policy/src/envelope.rs`: Full `VEYONIX-POLICY-ENVELOPE-V1` types, `PolicyTrustStore` (revocation precedence, key pinning), `canonical_json_string`, `build_policy_signing_message`, RFC 8259 `reject_duplicate_json_keys`, 9-step `verify_signed_policy_envelope_json`, replay/rollback state machine, and redacted `PolicySecurityEvent`.
- `apps/agent/crates/policy/src/error.rs`: Structured integrity error variants + redacted `security_event_code()`.
- `apps/agent/crates/policy/src/store.rs`: Added `PolicyStore::load_verified_envelope` and atomic `replay_state` / `last_verified_envelope_json` tracking.
- `apps/agent/crates/policy/src/sync.rs`: `PolicySyncer` now binds `(device_id, organization_id, PolicyTrustStore)`, requires signed `data.envelope`, verifies before touching `PolicyStore`, handles HTTP `503` safely, and never mutates active hash/replay state on failure.
- `apps/agent/crates/veyonix-agent/src/orchestrator.rs`:
  - `load_cached_policy_at_boot` authenticates `latest_policy_envelope` + `policy_replay_state` in `OfflineBootRestore` mode before touching `PolicyStore` or `EnforcementEngine`, and rejects tampered/downgraded/legacy-unsigned caches.
  - `sync_and_apply_policy` persists verified envelopes + replay state + flushes disk ONLY after verification, preserves last-known-good state on any failure, and records redacted `PolicySecurityEvent` entries.
  - `Command::RefreshPolicy` reports failed sync/verification honestly (`FAILED` + `securityEventCode` + preserved `policyHash`).

---

## 7. Offline Policy Behavior

- Authenticated envelopes are persisted verbatim alongside `policy_replay_state` in AES-256-GCM encrypted sled storage (`namespaces::POLICIES`).
- On offline reboot (before network auth succeeds), the agent re-verifies the persisted envelope signature, key trust/revocation status, payload hash, organization/device audience, and exact sequence/envelopeId/hash match against `policy_replay_state`.
- If the network or backend signing service (`503`) is unavailable, previously authenticated offline enforcement remains fully active without clearing rules or removing cached policies.
- If local disk cache is tampered with, replaced by an older envelope, signed by a newly revoked key, or contains legacy unsigned JSON, boot restoration fails closed and records a redacted `PolicySecurityEvent`.

---

## 8. Security Test Inventory

| Requirement                                                              | Backend Unit (`PolicyEnvelopeIntegrity.test.ts`) | Backend E2E (`PolicySignedDelivery.e2e.test.ts`) | Rust (`policy_integrity_tests.rs` & `orchestrator.rs`)                            |
| ------------------------------------------------------------------------ | ------------------------------------------------ | ------------------------------------------------ | --------------------------------------------------------------------------------- |
| Invalid signature                                                        | Covered                                          | —                                                | Covered (`InvalidSignature`)                                                      |
| Modified payload                                                         | Covered                                          | —                                                | Covered (`InvalidSignature`)                                                      |
| Modified organization ID                                                 | Covered                                          | Covered (DB RLS + poisoned Redis cache)          | Covered (`AudienceMismatch`)                                                      |
| Modified device audience                                                 | Covered                                          | Covered                                          | Covered (`AudienceMismatch`)                                                      |
| Unknown signing key ID                                                   | Covered                                          | —                                                | Covered (`UntrustedSigningKey`)                                                   |
| Revoked signing key                                                      | Covered                                          | Covered                                          | Covered (`RevokedSigningKey`, overrides `trusted_keys`)                           |
| Malformed signature                                                      | Covered                                          | —                                                | Covered (`MalformedSignature`)                                                    |
| Unsupported envelope version                                             | Covered                                          | —                                                | Covered (`UnsupportedEnvelopeVersion`)                                            |
| Invalid payload schema / duplicate keys                                  | Covered                                          | —                                                | Covered (`InvalidSchema`, `DuplicateJsonField`)                                   |
| Replay of older envelope                                                 | Covered                                          | —                                                | Covered (`ReplayDetected`)                                                        |
| Unauthorized rollback                                                    | Covered                                          | —                                                | Covered (`UnauthorizedRollback`)                                                  |
| Tampered persisted envelope                                              | —                                                | —                                                | Covered (`orchestrator.rs` boot rejection + redacted event)                       |
| Invalid / downgraded / legacy cached envelope at boot                    | —                                                | —                                                | Covered (`orchestrator.rs` & `policy_integrity_tests.rs`)                         |
| Signing service unavailable                                              | Covered (`503`)                                  | Covered (`503` on both endpoints)                | Covered (HTTP `503` preserves LKG)                                                |
| Key rotation old -> new + revoke old                                     | Covered                                          | Covered (`key-v1` -> `key-v2`)                   | Covered (`key-v1` -> `key-v2` -> revoke `key-v1`)                                 |
| Valid signature / application / persistence / boot restore               | Covered                                          | Covered (both endpoints)                         | Covered                                                                           |
| Authorized administrative rollback                                       | Covered                                          | —                                                | Covered (+ post-rollback replay rejected)                                         |
| LKG survives failed sync                                                 | —                                                | —                                                | Covered (live local HTTP test in `orchestrator.rs` & `policy_integrity_tests.rs`) |
| Cross-language deterministic vectors (`policy-envelope-v1.vectors.json`) | Covered (Node `node:crypto`)                     | —                                                | Covered (Rust `ring`)                                                             |

---

## 9. Verification Results

### Local Verification (Kali Linux x86_64)

| Check                                                                                                  | Result                                                                               |
| ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------ |
| Shared packages build (`@veyonix/shared-types`, `@veyonix/shared-config`)                              | **PASS**                                                                             |
| Workspace TypeScript typecheck (`pnpm typecheck`)                                                      | **PASS (0 errors)**                                                                  |
| Backend & E2E policy test TypeScript check                                                             | **PASS (0 errors)**                                                                  |
| Workspace ESLint (`pnpm lint`)                                                                         | **PASS (0 errors, 0 warnings)**                                                      |
| Backend non-mutating Prettier check (`format:check`)                                                   | **PASS**                                                                             |
| Backend production build (`pnpm backend:build`)                                                        | **PASS**                                                                             |
| Backend unit tests (`pnpm --filter=@veyonix/backend test`)                                             | **PASS — 16/16 files, 113/113 tests**                                                |
| Rust formatting (`cargo fmt --all -- --check`)                                                         | **PASS**                                                                             |
| Rust workspace tests (`cargo test --workspace --locked`)                                               | **PASS — 144 passed, 0 failed, 1 ignored**                                           |
| Rust strict Linux Clippy (`cargo clippy --workspace --all-targets --locked -- -D warnings`)            | **PASS**                                                                             |
| Rust Windows GNU cross-compilation (`cargo check --workspace --target x86_64-pc-windows-gnu --locked`) | **PASS _(compilation only — NOT Windows runtime qualification)_**                    |
| Local PostgreSQL / Redis E2E execution                                                                 | Deferred to hosted GitHub Actions CI (no local PG/Redis daemon running on Kali host) |

### Hosted GitHub Actions CI (PR Verification)

Hosted CI (`lint`, `security-audit`, `unit-tests`, `integration-tests` on PG 17+Redis 7 and PG 18+Redis 8 including `PolicySignedDelivery.e2e.test.ts`, `build`, `rust-agent` on `ubuntu-latest` and `windows-latest`, and `docker`) runs on the Pull Request opened from `feat/policy-integrity-hardening` -> `main` and is recorded in the final handover summary.

---

## 10. Known Limitations

1. **No Live Windows 10/11 Runtime Execution in T0M.8:** Windows MSVC compilation/unit tests run in GitHub Actions `windows-latest`, and Windows GNU cross-compilation passed locally; actual Windows service boot/reboot enforcement qualification remains gated on clean Windows 10/11 VMs (separate mission).
2. **Backend Administrative Rollback Persistence Metadata:** Standard `AdminPolicyController` policy updates and rollbacks currently increment `compiled_policies.version` monotonically (`sequence == policyVersion`), which cleanly updates effective rules without decreasing `policyVersion`. Explicit version-decrement rollback envelopes (`rollback: { targetPolicyVersion, previousPolicyVersion, reason }`) are fully implemented and verified in `PolicySigningService`, `PolicyEnvelopeCrypto`, and the Rust agent verifier; exposing a dedicated admin REST rollback route that persists rollback audit metadata into `compiled_policies` is a clean follow-up enhancement.
3. **Agent Key Distribution Automation:** `PolicyTrustStore` pins public keys and revocations via `agent.toml` / `VEYONIX_POLICY__*` configuration; automated signed trust-root bundle distribution (TUF-style root rotation) is deferred to a later release-engineering phase.

---

## 11. Production Key Provisioning Requirements

Before any staging or production deployment:

1. Generate a dedicated Ed25519 policy-signing keypair inside an enterprise KMS/HSM (AWS KMS / GCP Cloud KMS / Azure Key Vault / HashiCorp Vault Transit) — **never** reuse device identity keys or release-signing keys.
2. Mount or inject the private signing key exclusively into the API control plane (`PROCESS_ROLE=api`) via secret volume (`POLICY_SIGNING_PRIVATE_KEY_FILE` on a `0400` root/service-owned non-symlink path) or KMS adapter; never commit keys or embed them in Docker images.
3. Distribute only the 64-char hex public key and stable `keyId` (e.g., `policy-signing-prod-2027-q1`) to endpoint `agent.toml` (`[policy.trusted_keys]`) during installer provisioning.
4. Maintain an operational key-rotation & emergency-revocation runbook exercising `revoked_key_ids` before launch.

---

## 12. Remaining Risks

- **Endpoint Local Admin Compromise:** A local Windows Administrator with SYSTEM privileges could edit `agent.toml` to pin a rogue public key unless `agent.toml` is protected by Windows NTFS ACLs / tamper protection and host integrity monitoring.
- **Clock Skew / Envelope Freshness:** Current verification checks RFC 3339 validity of `compiledAt`/`issuedAt` and monotonic `sequence` ordering; adding optional signed `expiresAt` grace windows (carefully balanced against legitimate multi-week offline laptops) should be evaluated with enterprise customers.
- **Unenrolled / First-Boot Policy Loss:** Before a device receives its first valid signed policy, an unconfigured `trusted_keys` map fails closed (zero policy applied), requiring installer/MDM provisioning to inject pinned public keys cleanly at deployment time.
