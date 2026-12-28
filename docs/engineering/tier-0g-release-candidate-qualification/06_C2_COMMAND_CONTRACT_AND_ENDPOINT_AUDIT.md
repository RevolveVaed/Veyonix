# 06 — C2 Command Contract & Endpoint Behavior Audit

**Workstream:** E — C2 Command Contract & Endpoint Behavior Audit  
**Status:** **`PASS` (14/14 Machine-Verified Parity; 1 Critical False-Success Bug `T0G-C2-001` Discovered, Remediated & Unit-Tested)**

---

## 1. Critical Finding `T0G-C2-001` (P0/P1) — Silent No-Op False Success on `ENABLE_FOCUS_MODE` / `DISABLE_FOCUS_MODE`

Auditing [orchestrator.rs](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/crates/veyonix-agent/src/orchestrator.rs) against [FocusModeRule](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/crates/enforcement-focus/src/rule.rs) and [FocusModeEnforcer](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/crates/enforcement-focus/src/enforcer.rs) uncovered **three compound defects**:

1. **Schema Mismatch (`0` Rules Applied!):** `orchestrator.rs` sent camelCase `{ enabled, durationSecs, blockedDomains, blockedApps }` without `start_time` or `end_time`, causing `serde_json::from_value::<FocusModeRule>` to fail silently and skip the rule (`rules_applied = 0`)!
2. **Dropped Error & Fake `"SUCCEEDED"` + Policy Wipe:** `orchestrator.rs` ignored the `HashMap` return value of `engine.apply_policy(&[focus_rule], ...)`, unconditionally reported `"SUCCEEDED"`, and passed ONLY `[focus_rule]` (wiping baseline `website_filter`/`app_block`/`usb_block` policies!).
3. **Broken Immediate Rollback on `DISABLE_FOCUS_MODE`:** `FocusModeEnforcer::apply` did not invoke `rollback()` when `rules` became empty while `currently_active == true`, and `spawn_monitor` skipped ticks whenever `rules.is_empty()`!

### Remediation & Verification

- Updated `orchestrator.rs` (`build_c2_focus_mode_rule`): generates a genuine `FocusModeRule` (`start_time`, `end_time`, `allow_weekends: true`, `blocked_domains`, `blocked_executables`), merges with baseline synced policy rules, inspects `outcomes.get("focus_mode")`, and reports `"FAILED"` (`FOCUS_MODE_ENFORCEMENT_FAILED` / `FOCUS_MODE_ROLLBACK_FAILED`) whenever enforcement fails or applies `0` rules.
- Updated `FocusModeEnforcer::apply`: tracks `had_website_rules`/`had_app_rules`, propagates delegate errors honestly, and immediately rolls back active focus restrictions when rules are cleared or the window closes.
- Added Rust test `c2_focus_mode_rule_applies_genuinely_and_rolls_back_immediately` — verified passing under `cargo test --workspace --locked` (`109` passed, `0` failed, `1` ignored).

---

## 2. Machine-Verified 14-Command Cross-Layer Parity Matrix

Automated extraction confirmed **`TS_C2_COUNT=14`, `RS_C2_COUNT=14`, `EXACT_PARITY=true`** between [c2-capabilities.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/devices/domain/c2-capabilities.ts) and [dispatcher.rs](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/crates/commands/src/dispatcher.rs):

|   # | Command                | Backend Classification | DB Enum | Backend Dispatch         | Rust Agent Behavior                                                                                                       | Honesty Audit                             |
| --: | ---------------------- | ---------------------- | ------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
|   1 | `PING`                 | `SUPPORTED`            | No (WS) | WS ping/pong             | Responds with `Pong`                                                                                                      | Genuine                                   |
|   2 | `GET_AGENT_STATUS`     | `SUPPORTED`            | Yes     | `201` (scoped RBAC)      | Returns version, policyHash, uptime, 14 capabilities                                                                      | Genuine                                   |
|   3 | `REFRESH_POLICY`       | `SUPPORTED`            | Yes     | `201` (scoped RBAC)      | Immediate ETag policy sync & enforce                                                                                      | Genuine                                   |
|   4 | `SYNC_TELEMETRY`       | `SUPPORTED`            | Yes     | `201` (scoped RBAC)      | Flushes encrypted sled telemetry WAL                                                                                      | Genuine                                   |
|   5 | `COLLECT_DIAGNOSTICS`  | `SUPPORTED`            | Yes     | `201` (scoped RBAC)      | Redacted OS/version/uptime/CPU/RAM/WS/policyHash (0 secrets)                                                              | Genuine                                   |
|   6 | `ENABLE_FOCUS_MODE`    | `SUPPORTED`            | Yes     | `201` (scoped RBAC)      | Validated `60..28800s` `FocusModeRule` merged w/ baseline, inspects real outcome                                          | **Fixed (`T0G-C2-001`)**                  |
|   7 | `DISABLE_FOCUS_MODE`   | `SUPPORTED`            | Yes     | `201` (scoped RBAC)      | Re-applies baseline & immediately rolls back active focus session, inspects outcome                                       | **Fixed (`T0G-C2-001`)**                  |
|   8 | `RESTART_AGENT`        | `SUPPORTED`            | Yes     | `201` (`devices.manage`) | Reports `SUCCEEDED` first, then triggers graceful orchestrator drain via `restart_tx`                                     | Genuine (Windows SCM live test `BLOCKED`) |
|   9 | `LOCK_DEVICE`          | `BLOCKED_BY_PLATFORM`  | Yes     | `201` (`devices.manage`) | Windows `LockWorkStation`/`WTSDisconnectSession`; fails cleanly on Linux                                                  | Genuine (Windows VM `BLOCKED`)            |
|  10 | `UPDATE_AGENT`         | `PARTIALLY_SUPPORTED`  | Yes     | `201` (`devices.manage`) | Checks updates; reports `FAILED / UNSUPPORTED_CAPABILITY` until production-signed MSI release exists (zero fake success!) | Honest fail-closed                        |
|  11 | `QUARANTINE_DEVICE`    | `UNSAFE_TO_ENABLE`     | Yes     | **Rejected `422`**       | Fails closed (`UNSUPPORTED_CAPABILITY`)                                                                                   | Fail-closed verified                      |
|  12 | `SHUTDOWN_AGENT`       | `UNSAFE_TO_ENABLE`     | No      | **Rejected `422`**       | Fails closed (`UNSUPPORTED_CAPABILITY`)                                                                                   | Fail-closed verified                      |
|  13 | `REFRESH_CERTIFICATE`  | `UNSUPPORTED`          | No      | **Rejected `422`**       | Fails closed (`UNSUPPORTED_CAPABILITY`)                                                                                   | Fail-closed verified                      |
|  14 | `UPDATE_CONFIGURATION` | `UNSUPPORTED`          | No      | **Rejected `422`**       | Fails closed (`UNSUPPORTED_CAPABILITY`)                                                                                   | Fail-closed verified                      |

---

## 3. Command Authorization & Replay Integrity Re-Verified

- Explicit `DENY` on `commands.execute` can no longer be bypassed via `devices.manage` fallback (`T0G-SEC-002`).
- Reusing another device's `idempotencyKey` returns `409 IDEMPOTENCY_KEY_CONFLICT` (`T0G-SEC-003`).
- Agent deduplicates processed command IDs (`ProcessedCommands`), backend WS & REST endpoints guard monotonic terminal states (`SUCCEEDED`/`FAILED`/`EXPIRED`/`CANCELLED` cannot be overwritten).
