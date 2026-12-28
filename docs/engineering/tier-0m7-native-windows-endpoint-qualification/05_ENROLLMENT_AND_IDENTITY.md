# 05 — Enrollment & Device Identity Qualification Preflight

## 1. Source-Verified End-to-End Enrollment & Auth Flow

Audited across `apps/agent/crates/veyonix-agent/src/orchestrator.rs`, `apps/agent/crates/crypto/src/identity.rs`, `apps/agent/crates/network/src/client.rs`, and `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts`:

1. **Keypair Generation:** On first enrollment (when `namespaces::IDENTITY / credentials_ed25519` is absent and `enrollment.token` is configured), `DeviceIdentity::generate()` generates a fresh Ed25519 PKCS#8 keypair using `ring::rand::SystemRandom`, computing a 64-hex public key and SHA-256 `key_fingerprint`.
2. **Atomic Token Consumption (`POST /api/v1/agent/enroll`):** Backend hashes the raw token (`SHA-256`), executes `consumeEnrollmentTokenAtomic` inside a PostgreSQL transaction, establishes org RLS context (`runInOrgRlsOnTx`), creates the `Device` (`status = ACTIVE`, `deviceSecretHash = 'ed25519-only'`), optionally attaches `deviceGroupMembership`, and logs `DEVICE_ENROLLED` audit entry.
3. **Durable Persistence Before Auth:** Agent writes `DeviceCredentials` (`device_id`, `organization_id`, `identity`) to encrypted `StorageEngine` and calls `storage.flush()` before requesting its first challenge — preventing duplicate device creation on subsequent restarts.
4. **Ed25519 Challenge-Response (`auth/challenge` -> `auth/verify`):**
   - Backend stores a single-use 32-byte random nonce in Redis (`SETEX`) and consumes it atomically (`GETDEL`) during verification.
   - Agent signs `"veyonix-auth-v1:{device_id}:{challenge_id}:{nonce}"` and receives a short-lived device JWT, scheduling proactive refresh at 80% of TTL (`compute_refresh_delay_secs`).
5. **Fail-Closed Negative Handling:**
   - Invalid/expired/used enrollment tokens return HTTP `401`/`403`/`404`/`409`/`422`; `is_permanent_auth_or_enroll_error` fails closed without infinite retry loops.
   - Revoked/suspended devices are rejected at `auth/challenge` (`DeviceSuspendedError` / HTTP `403`), on heartbeat (`HTTP 403`), and over WebSocket (`4403` / `session.revoke`), stopping the orchestrator cleanly.
   - Multi-tenant isolation is enforced by PostgreSQL RLS (`withDeviceContext`) and device-scoped JWT claims (already verified in backend E2E suites across PG 17 & PG 18).

## 2. Live Windows 10 & Windows 11 Test Matrix (`BLOCKED`)

| Test ID | Scenario | Windows 10 | Windows 11 |
|---|---|---|---|
| `WIN-ENROLL-001` | Fresh enrollment with disposable org token + `DEVICE_ENROLLED` backend audit | `BLOCKED` | `BLOCKED` |
| `WIN-ENROLL-002` | Repeated service restarts & VM reboot reuse persisted Ed25519 identity (no duplicate device) | `BLOCKED` | `BLOCKED` |
| `WIN-ENROLL-003` | Invalid / expired / already-consumed enrollment token fails closed | `BLOCKED` | `BLOCKED` |
| `WIN-ENROLL-004` | Revoked device rejected on heartbeat/auth/WebSocket and terminates cleanly | `BLOCKED` | `BLOCKED` |
| `WIN-ENROLL-005` | Cross-org isolation (Org A enrolled VM cannot fetch Org B policy/commands) | `BLOCKED` | `BLOCKED` |
| `WIN-ENROLL-006` | Clean purge + re-enrollment recovery procedure | `BLOCKED` | `BLOCKED` |
