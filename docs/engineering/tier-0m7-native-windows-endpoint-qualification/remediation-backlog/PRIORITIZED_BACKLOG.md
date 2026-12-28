# Tier 0M.7 — Prioritized Remediation Backlog

## 1. Preflight Defects Remediated During Tier 0M.7

| ID | Severity | File(s) | Defect & Remediation | Regression Test |
|---|---|---|---|---|
| `T0M7-PREFLIGHT-001` | **P1 — High** | `apps/agent/crates/veyonix-agent/src/orchestrator.rs` | Fresh MSI install starts `VeyonixAgent` (`ServiceControl Start="install"`) with empty `enrollment.token`, previously causing immediate fatal exit and an endless 15s Windows SCM crash-restart loop. Remediated to enter explicit fail-closed standby (`await shutdown_rx.recv()`) with zero network calls until configured and restarted. | `orchestrator::tests::unconfigured_service_stands_by_cleanly_until_shutdown_without_crash_loop` |
| `T0M7-PREFLIGHT-002` | **P1 — High** | `apps/agent/crates/enforcement-focus/src/enforcer.rs` | `FocusModeEnforcer::spawn_monitor` activated scheduled focus windows without updating `had_website_rules`/`had_app_rules`, causing subsequent `DISABLE_FOCUS_MODE` / `apply(&[])` to skip hosts/app rollback and leave restrictions permanently stuck active. Remediated via `reconcile_monitor_tick()`. | `enforcement_focus::enforcer::tests::scheduled_activation_followed_by_disable_rolls_back_focus_hosts_entries` |
| `T0M7-PREFLIGHT-005` | **P2 — Moderate** | `apps/agent/crates/heartbeat/src/sender.rs` | `HeartbeatSender::send_ping` called blocking `sys.refresh_all()` + `Disks::new_with_refreshed_list()` synchronously on the Tokio async executor every 30s. Remediated to run targeted `refresh_cpu_usage()` + `refresh_memory()` + disks inside `tokio::task::spawn_blocking`. | `heartbeat::sender::tests::collects_heartbeat_metrics_via_blocking_pool` |

## 2. Remaining Prioritized Backlog (Blocking Production Release)

### P0 — Release Blockers
1. **`P0-WIN-VM-QUAL` (Environment Blocker):** Provision clean, snapshotted disposable **Windows 10 x64** and **Windows 11 x64** VMs, authenticate GitHub CLI (`gh auth login`), download the exact CI-built MSI artifact, and execute `scripts/Invoke-VeyonixWindowsQualification.ps1` plus full enrollment, policy, C2, reboot, upgrade, and uninstall test suites across both OS versions.
2. **`P0-WIN-PROD-SIGN` (Production Code & Update Signing):** Provision production Authenticode certificate (EV/OV or HSM) and offline Ed25519 release-signing key custody (zero keys in repo/CI), and implement unattended Authenticode-verified MSI execution + rollback inside `Command::UpdateAgent`.

### P1 — High Priority Security & Product Hardening
3. **`P1-WEBSITE-BYPASS` (`P1-5`):** Add IPv6 (`:: <domain>`) hosts entries, call Windows `DnsFlushResolverCache()` (`dnsapi.dll`) after hosts updates, and design managed-browser DoH policy / WFP enforcement to close browser DoH bypass.
4. **`P1-APP-CONTROL`:** Upgrade `AppBlockEnforcer` beyond filename-only `sysinfo` 5s polling (e.g., SHA-256 hash / Authenticode signer verification and Windows WDAC/AppLocker integration) for enterprise tamper resistance.
5. **`P1-POLICY-SIGN`:** Add Ed25519 signature generation in backend `AdminPolicyController`/`worker-runtime` and pinned-key signature verification in agent `PolicySyncer`/`PolicyStore` if offline policy-origin non-repudiation is required.
6. **`P1-FRONTEND-DOCKER` (`P1-1`) & `P1-CI-BROWSER-E2E` (`P1-4b`):** Add production frontend container/Nginx/CSP and hosted Playwright/Chromium CI job.

### P2 — Moderate Operational & Hygiene Improvements
7. **`T0M7-PREFLIGHT-007` (MSI MajorUpgrade Config Preservation Audit):** Verify empirically on Windows 10/11 whether `MajorUpgrade Schedule="afterInstallInitialize"` + `DefaultConfigFile Permanent="no"` preserves modified `agent.toml` across `0.1.0 -> 0.2.0` upgrades; adjust `Schedule="afterInstallExecute"` if needed.
8. **`T0M7-PREFLIGHT-008` (Uninstall Enforcement Rollback Hook):** Document or provide an explicit administrator unenroll/cleanup step so uninstalling an actively restricted endpoint cleans up `VEYONIX-MANAGED` hosts entries and `USBSTOR\Start` when desired.
9. **`T0M7-PREFLIGHT-003` (Legacy Policy Hash Alignment):** Align legacy `CompileEffectivePolicyUseCase.ts:30` to use `stableJsonStringify` (matching `AdminPolicyController`/`worker-runtime`) and align empty-policy ETag hash (`"{}"` SHA-256 vs `"empty"`).
10. **`T0M7-PREFLIGHT-006` (C2 Focus Persistence & WS `tls_verify`):** Persist C2 `ENABLE_FOCUS_MODE` overrides with `expires_at` across service restarts; wire `config.server.tls_verify` into `tokio_tungstenite` connector if custom lab CA/TLS controls are needed.
11. **`P2-MISC` (`P2-1`/`P2-2`/`P2-3`):** Operator runbook promotion, `Policies.tsx` notice-clear race cleanup, `3` moderate production npm advisories, and authentic Veyonix `LICENSE` determination.
