# 05 — Agent V1 Security and Realtime Verification Report

**Document title:** Veyonix Tier 0B — Agent V1 Security and Realtime Verification Report
**Version:** 1.0.0
**Generation date:** 2026-12-21
**Scope:** Independent audit of `apps/backend/tests/e2e/agent/AgentV1Ed25519AndRealtime.e2e.test.ts`, independent verification of `IRA-007` (multi-node WebSocket ownership, frame abuse limits, command state integrity), Ed25519 identity/auth/replay/policy/telemetry security, and Rust endpoint agent lifecycle & DPAPI/ACL verification (`IRA-006`, `IRA-003`).

---

## Evidence References

- `task-3334` (`steps/3334/output.txt`, exit `0`, `2026-12-21T08:38:50Z`): `AgentV1Ed25519AndRealtime.e2e.test.ts` **`5/5` passed (`1135ms`)** under live PostgreSQL 18.6 (`veyonix_runtime`, `RLS_ENFORCE_RUNTIME_ROLE=true`) and Redis 8.0.6.
- `task-3335` (`steps/3335/output.txt`, exit `0`, `2026-12-21T08:38:12Z`): Rust workspace `cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (`veyonix-agent`: `7/7`, `veyonix-crypto`: `11/11`, `veyonix-storage`: `3/3`, `veyonix-websocket`: `2/2`, `veyonix-telemetry`: `1/1`, `veyonix-policy`: `23/23`).
- Source files inspected: `apps/backend/tests/e2e/agent/AgentV1Ed25519AndRealtime.e2e.test.ts`, `apps/backend/src/websocket/redis-registry.adapter.ts`, `apps/backend/src/websocket/gateway.ts`, `apps/backend/src/modules/devices/domain/command-state.ts`, `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts`, `apps/backend/src/workers/worker-runtime.ts`, `apps/agent/crates/veyonix-agent/src/{main,service,orchestrator}.rs`, `apps/agent/crates/crypto/src/dpapi.rs`.

---

## Findings

### 1. Independent 5-Point Audit of `AgentV1Ed25519AndRealtime.e2e.test.ts`

| Required Criterion                                              | Result   | Evidence                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| --------------------------------------------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1. Test fixture uses `withOrgContext(...)`                      | **PASS** | Lines `667–681` resolve `orgTenantId` via `resolveOrganizationTenantId(prisma, orgId)` and wrap `prisma.deviceCommand.create` in `withOrgContext(prisma, { tenantId: orgTenantId, organizationId: orgId }, ...)`. Lines `754–765` likewise wrap the post-attack `updateMany` regression probe & readback inside `withOrgContext(...)`.                                                                                                                                                                                                                                                                                                                                                                                                                   |
| 2. Correct runtime DB role used                                 | **PASS** | Executed in `task-3334` with `DATABASE_RUNTIME_URL=postgresql://veyonix_runtime@127.0.0.1:5439/veyonix_test` and `RLS_ENFORCE_RUNTIME_ROLE=true`. Earlier `task-3242` proved `device_commands` enforces live RLS (`42501`) when `withOrgContext` was absent.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| 3. Dynamic `ws` import works in actual test environment         | **PASS** | Line `711` explicitly executes `const { default: WebSocketClient } = await import('ws');` inside the `IRA-007` test block (fixing `task-3249`'s `ReferenceError`). Line `435` imports `ws` similarly in the prior realtime test block. Both connect over real TCP (`ws://127.0.0.1:<port>/ws/v1/agent`).                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| 4. Exercises genuine realtime behavior                          | **PASS** | Starts a real Fastify HTTP/TCP server (`app.listen({ port: 0, host: '127.0.0.1' })`), opens live WebSocket connections using `ws`, dispatches commands through real Redis Pub/Sub -> WS `command.dispatch` frames, receives `command.ack`/`command.result`/`error` frames asynchronously, broadcasts `session.revoke` to forcibly terminate live sockets (`4403`), and tests real frame floods (`70` frames) and malformed JSON floods (`12` frames).                                                                                                                                                                                                                                                                                                    |
| 5. Assertions verify security properties, not just connectivity | **PASS** | Asserts: legacy `/api/v1/agent/auth` returns `404`; missing Ed25519 key returns `422`; `deviceSecret` never leaked; wrong-key signature returns `401` and burns challenge; challenge replay returns `401`; conditional ETag returns `304`; duplicate telemetry batches are idempotent; revoked socket closes `4403` and reconnect fails pre-upgrade (`403`); stale Node A `refreshAgent` and `unregisterAgentIfOwner` return `false` and preserve Node B; `CANCELLED` command rejects REST result (`409`), ignores REST ack, rejects WS result (`COMMAND_ALREADY_FINALIZED`), and blocks worker `PENDING -> DELIVERED` regression (`count === 0`); malformed JSON closes `1008` (`TOO_MANY_INVALID_FRAMES`); frame flood closes `1008` (`RATE_LIMITED`). |

### 2. Independent Assessment of `IRA-007` Root-Cause Closure

The `IRA-007` fix **genuinely resolves all three underlying defects**:

1. **Multi-node routing overwrite race:** `RedisConnectionRegistry.refreshAgent()` now runs atomic Lua script `REFRESH_IF_OWNER_LUA` (`GET` compare + `EXPIRE` only on exact match of canonical `{ orgId, nodeAddress, connectionId }`). Returns `boolean`; when `false`, `gateway.ts` closes the superseded local socket (`4000`) without touching the new owner's key.
2. **Unbounded inbound WS frames:** `gateway.ts` enforces payload byte limit (`1009`), per-socket fixed-window rate limit (`WS_MAX_FRAMES_PER_WINDOW` / `WS_RATE_LIMIT_WINDOW_MS`, emitting `RATE_LIMITED` and closing `1008` on repeated abuse), bounded in-flight async concurrency (`WS_MAX_INFLIGHT_FRAMES`, emitting `BACKPRESSURE`), and malformed-frame cutoff (`WS_MAX_INVALID_FRAMES`, emitting `TOO_MANY_INVALID_FRAMES` and closing `1008`).
3. **Command-state overwrites & `CANCELLED` regressions:** Shared `command-state.ts` defines canonical `TERMINAL_COMMAND_STATUSES` (`SUCCEEDED`, `FAILED`, `EXPIRED`, `CANCELLED`), `NON_TERMINAL_COMMAND_STATUSES`, `ACKABLE_COMMAND_STATUSES`, and `EXPIRABLE_COMMAND_STATUSES`, used atomically via conditional `updateMany` across `gateway.ts`, `AgentApiController.ts`, and `worker-runtime.ts`.

### 3. Windows Endpoint Agent (`IRA-006`, `IRA-003`)

- **Verified on Linux (`task-3335`):**
  - Synchronous `main()` removes duplicate Tokio runtime; `InitializedAgentRuntime::initialize()` completes enforcement/DPAPI/storage/orchestrator setup before `service.rs` reports `ServiceState::Running`.
  - `supervise_agent_runtime()` monitors `orchestrator_handle` inside `tokio::select!`; `veyonix-agent` (`7/7`) proves error/revocation/panic exits cleanly instead of hanging as a zombie.
  - `StorageEngine::open_zeroizing` accepts `Zeroizing<[u8; 32]>` directly.
  - `dpapi.rs` standardizes on `NT AUTHORITY\SYSTEM` (`SY`+`BA` SDDL) and `validate_windows_dacl_sddl()` (`11/11` crypto tests) fails closed on missing `P` flag, empty DACLs, or any Allow trustee outside `SY`/`S-1-5-18` and `BA`/`S-1-5-32-544`.
- **Blocked by infrastructure (Windows host required):**
  - `#[cfg(windows)]` compilation of `service.rs` and `windows_acl::verify_restricted_dacl` (`GetNamedSecurityInfoW` + `ConvertSecurityDescriptorToStringSecurityDescriptorW`).
  - Live Windows SCM `StartPending -> Running -> StopPending -> Stopped` transitions, failure exit codes, DPAPI cross-user decryption denial under `NT AUTHORITY\SYSTEM`, and NTFS DACL tamper rejection.

---

## Conclusion

Backend Agent v1 security, Ed25519 challenge-response authentication, replay resistance, `IRA-007` multi-node WS ownership/abuse/command-state hardening, and Linux-testable Rust agent supervision/SDDL validation are **Verified**. `AgentV1Ed25519AndRealtime.e2e.test.ts` passes all 5 audit criteria with genuine realtime and database-layer security assertions. **Windows native runtime verification remains blocked** pending `windows-latest` CI and a Windows test VM.

---

## Outstanding Actions

1. Run `.github/workflows/ci.yml` `rust-agent` matrix job on `windows-latest` (`cargo fmt --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`).
2. Execute live Windows VM acceptance testing for `veyonix-agent.exe run --service` under `NT AUTHORITY\SYSTEM` covering SCM failure/stop states, DPAPI isolation, and tampered NTFS DACL fail-closed rejection.
