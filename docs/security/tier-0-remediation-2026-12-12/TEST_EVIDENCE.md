# Veyonix Tier 0 Critical Remediation — Automated Test & Verification Evidence

**Reference Audit:** `VEYONIX-IRA-001`  
**Date:** 2026-12-12  
**Final Verification Run Log:** `steps/2768/output.txt` (Exit Code `0`, Duration `48s`)  
**Local Runtime Environment:**

- OS: Linux (`x86_64`)
- Node.js: `v22.24.0`, pnpm: `9.15.9`, TypeScript: `5.9.3`
- Rust / Cargo: `1.100.1` (`x86_64-unknown-linux-gnu`)
- Local Disposable PostgreSQL: `18.6` (`127.0.0.1:5439/veyonix_test`) — **PG 17 NOT verified locally**
- Local Disposable Redis: `8.0.6` (`127.0.0.1:6389`) — **Redis 7 NOT verified locally**
- Docker: Not installed locally — **Docker runtime NOT verified locally**
- Live DB Runtime Role During All E2E & Runtime RLS Tests: `veyonix_runtime` (`rolsuper = false`, `rolbypassrls = false`, `RLS_ENFORCE_RUNTIME_ROLE = true`)

---

## 1. Full Verification Command Results (Final Sweep)

| Stage | Command                                                            | Result       | Exact Evidence                                                                                                     |
| ----- | ------------------------------------------------------------------ | ------------ | ------------------------------------------------------------------------------------------------------------------ |
| 1     | `pnpm --filter=@veyonix/backend exec prisma validate`              | **PASS (0)** | Schema valid (7 migrations deployed cleanly to `veyonix_test`)                                                     |
| 2     | `pnpm --filter=@veyonix/backend typecheck`                         | **PASS (0)** | `tsc --noEmit` — 0 errors                                                                                          |
| 3     | `pnpm --filter=@veyonix/backend lint`                              | **PASS (0)** | `eslint src --ext .ts` — 0 errors, 0 warnings                                                                      |
| 4     | `pnpm --filter=@veyonix/backend format:check` + non-mutating probe | **PASS (0)** | 0 unformatted files in `src/`; probe on `/tmp/veyonix_fmt_probe.ts` exited `1` with identical SHA-256 before/after |
| 5     | Shared + backend clean production `build`                          | **PASS (0)** | `dist/server.js` & `dist/worker.js` emitted; `0` unresolved `@config`/`@modules`/`@shared` aliases                 |
| 6     | `pnpm --filter=@veyonix/backend test`                              | **PASS (0)** | **9/9 files, 54/54 tests passed**, 0 failed, 0 skipped                                                             |
| 7     | `pnpm --filter=@veyonix/backend test:integration`                  | **PASS (0)** | **3/3 files, 20/20 tests passed**, 0 failed, 0 skipped                                                             |
| 8     | `pnpm --filter=@veyonix/backend test:e2e` (live `veyonix_runtime`) | **PASS (0)** | **6/6 files, 67/67 tests passed**, 0 failed, 0 skipped                                                             |
| 9     | `pnpm --filter=@veyonix/frontend typecheck && build`               | **PASS (0)** | 0 TS errors; production bundle built in `1.86s`                                                                    |
| 10a   | `cargo fmt --all -- --check`                                       | **PASS (0)** | Zero formatting drift across workspace                                                                             |
| 10b   | `cargo clippy --workspace --all-targets -- -D warnings`            | **PASS (0)** | Zero clippy errors or warnings across all 18 crates                                                                |
| 10c   | `cargo test --workspace`                                           | **PASS (0)** | **83 passed, 0 failed, 1 ignored** (pre-existing ignored doc-test in `veyonix_enforcement`)                        |

**Combined Local Automated Test Summary:** **224 passed, 0 failed, 1 pre-existing ignored doc-test** (141 backend + 83 Rust; up from 133 backend + 74 Rust baseline).

---

## 2. Finding-by-Finding Security Test Coverage

### IRA-002 (Cross-Tenant PolicyAssignment & CompiledPolicy Trigger)

- **Integration (`tests/integration/security/PostgresRlsIsolation.test.ts`):**
  - Positive DB inserts for Org A's own `TENANT`, `SITE`, and `GROUP` auto-populate authoritative `organizationId` and `tenantId`.
  - Org B `SELECT` under RLS returns `0` rows from `policy_assignments`.
  - Negative DB inserts targeting Org B's `TENANT`, `SITE`, `GROUP`, or `DEVICE`, explicit mismatched `organizationId`, and cross-policy `UPDATE` all reject at trigger level.
  - Spoofed `compiled_policies` `INSERT` and cross-tenant `UPDATE` reject with SQLSTATE `42501`.
- **E2E (`tests/e2e/security/Phase1Security.e2e.test.ts`):**
  - Positive API assignments for own `TENANT`, `SITE`, and `GROUP` return `201`.
  - Negative API assignments for Org B `TENANT` (`403`), Org B `SITE` (`404`), Org B `GROUP` (`404`), and forged body `organizationId` (`403`) fail with `0` partial records persisted.

### IRA-001 (Live Runtime PostgreSQL RLS & Role Separation)

- **Integration (`tests/integration/security/PostgresRlsIsolation.test.ts`):**
  - Verified `ENABLE` + `FORCE ROW LEVEL SECURITY` on all **19** tenant tables and `rolsuper=false, rolbypassrls=false, rolcanlogin=true, rolcreatedb=false, rolcreaterole=false` on `veyonix_runtime`.
  - Verified `assertRuntimeDatabaseRole(prisma, true)` throws for privileged owner connection and succeeds for `veyonix_runtime`.
  - Verified `veyonix_runtime` gets `42501` permission denied on `_prisma_migrations` and `CREATE TABLE`.
  - Verified single-connection pool (`poolMax: 1`) returns `0` rows unscoped, isolates Org A1 inside `withOrgContext`, and returns `0` rows immediately after both committed and rolled-back transactions (zero GUC leakage).
  - Verified nested cross-org context switching throws `ForbiddenError`.
  - Verified `withDeviceContext` isolates strictly to a single device, hides `policies`, and blocks `DELETE`.
  - Verified 10 concurrent interleaved Org A / Org B requests return 100% isolated data.
- **E2E (`Phase1Security`, `AgentV1Ed25519AndRealtime`, `WorkerAndObservability`, `Auth`, `CompiledServerLifecycle`, `Fastify5Compatibility`):**
  - All **67/67** E2E tests executed live with `DATABASE_RUNTIME_URL=postgresql://veyonix_runtime@127.0.0.1:5439/veyonix_test` and `RLS_ENFORCE_RUNTIME_ROLE=true`.
  - Verified BullMQ `policy-sync` worker rejects forged cross-tenant `organizationId` job without compiling a policy.

### IRA-003 (DPAPI & Restrictive Key File Hardening — Unix & SDDL Unit Proofs)

- **Rust Unit (`crates/crypto/src/dpapi.rs` & `crates/veyonix-agent/src/main.rs`):**
  - Verified envelope roundtrip, rejection of empty secrets and corrupted/truncated envelopes, atomic overwrite, Unix `0o700` dir + `0o600` key file permissions, refusal to read `0o644` key file, fail-closed refusal to regenerate corrupted `storage.key.dpapi`, and exact SDDL invariants (`D:P`, `SY`, `BA`, no `BU`/`AU`/`WD`).
  - _Windows runtime verification remains `IMPLEMENTED_NOT_VERIFIED` — see `WINDOWS_VERIFICATION.md`._

### IRA-004 (Strict Env Boolean Parsing & Production Defaults)

- **Unit (`tests/unit/platform/Phase2APlatformHardening.test.ts`):**
  - Verified `'false'`, `'FALSE'`, `' False '`, `'0'` parse to `false` and `'true'`, `'TRUE'`, `' True '`, `'1'` parse to `true` for all boolean env vars.
  - Verified `''`, `' '`, `'yes'`, `'no'`, `'on'`, `'off'`, `'enabled'`, `'disabled'`, `'2'`, `'invalid'` fail Zod validation.
  - Verified `NODE_ENV=production` and `NODE_ENV=staging` default `SWAGGER_ENABLED=false` and `RLS_ENFORCE_RUNTIME_ROLE=true`.
- **Compiled-Server E2E (`tests/e2e/platform/CompiledServerLifecycle.e2e.test.ts`):**
  - Real `node dist/server.js` with `SWAGGER_ENABLED=false` and `OTEL_ENABLED=false` serves `404` on `/docs/json`.
  - Real `node dist/server.js` with `OTEL_ENABLED=yes` exits `1` at startup with `Invalid boolean environment value`.

### IRA-008 (Worker Health Endpoints & Graceful Shutdown)

- **Compiled-Worker E2E (`tests/e2e/platform/WorkerAndObservability.e2e.test.ts`):**
  - Real `node dist/worker.js` serves `GET /health/live` (`200`, `alive`) and `GET /health/ready` (`200`, `ready`, `postgres: true`, `redis: true`, `workersRunning: 8`, `totalWorkers: 8`) and exits `0` cleanly on duplicate SIGTERM.

### IRA-005 & IRA-006 (Rust Protocol & Lifecycle)

- **Rust Unit (`crates/websocket/src/message.rs`, `crates/commands/src/types.rs`, `crates/veyonix-agent/src/orchestrator.rs`):**
  - Verified deserialization of canonical backend `command.dispatch` and `session.revoke` frames and camelCase `type`/`timestampMs` serialization of outbound `command.ack` and `command.result`.
  - Verified parsing of all 8 canonical backend `CommandType` values and rejection of unknown commands.
  - Verified proactive JWT refresh computation (80% TTL) and bounded command deduplication.

### IRA-007 (WebSocket Security Hardening)

- **E2E (`tests/e2e/agent/AgentV1Ed25519AndRealtime.e2e.test.ts`):**
  - Verified unauthenticated WS upgrade rejected with HTTP `401` before handshake.
  - Verified malformed WS payload returns structured `INVALID_PAYLOAD` error frame without disconnect.
  - Verified WS `command.ack` + `command.result` finalizes command and subsequent tampering returns `COMMAND_ALREADY_FINALIZED` (both WS and REST `409`).
  - Verified live revocation closes WS with `4403` and subsequent reconnect attempt is rejected with HTTP `403` before handshake.

### IRA-009 (Atomic Refresh Rotation & Multi-Org Session Binding)

- **E2E (`tests/e2e/security/Phase1Security.e2e.test.ts`):**
  - Verified simultaneous `Promise.all` refresh with identical cookie yields `[200, 401]` (`REFRESH_TOKEN_FAMILY_COMPROMISED`) with zero double-spend.
  - Verified user belonging to Org A and Org B who logs into Org B remains bound to Org B after refresh.
