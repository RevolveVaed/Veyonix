# 07 — Policy Enforcement Preflight & Honest Maturity Classification

## 1. End-to-End Policy Sync & Compilation Audit

- **Backend Compilation:** `AdminPolicyController` (`line 310`) and `worker-runtime.ts` (`line 463`) compile policies via `PolicyCompilerService` (`GLOBAL -> ORG -> SITE -> GROUP -> USER -> DEVICE`, prototype-pollution-safe `deepMerge`) and hash with deterministic sorted-key JSON (`stableJsonStringify`/`stableStringify`), matching Rust `PolicyStore`'s `serialize_sorted`.
  - *Minor residual discrepancy (`T0M7-PREFLIGHT-003`):* Legacy `CompileEffectivePolicyUseCase.ts:30` still hashes unsorted `JSON.stringify(compiledPayload)`, and `AgentApiController.getPolicy` returns `hash: "empty"` when no compiled policy exists (whereas Rust hashes `{}` to `44136fa...`, preventing `304 Not Modified` until a first policy is compiled).
- **Policy Signature Status:** Offline cryptographic Ed25519 signing of compiled policy documents is **`NOT IMPLEMENTED`**. Policy integrity currently relies on TLS transport security + Ed25519-authenticated device JWT + SHA-256 ETag comparison.
- **Offline Boot Cache (`orchestrator.rs:146-163, 644-682`):** Previously synced policies are persisted inside encrypted `StorageEngine` (`latest_policy`) and re-applied at boot before network connectivity is established.

## 2. Module-by-Module Implementation Maturity & Known Gaps

### 2.1 Website Restriction (`crates/enforcement-website`)
- **Implemented Mechanism:** RFC 1123 hostname validation (blocks newline/comment/whitespace injection) + atomic `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` with 5-attempt retry on `ERROR_SHARING_VIOLATION`/`ERROR_ACCESS_DENIED` writing `0.0.0.0 <domain>` entries inside `# --- VEYONIX-MANAGED BEGIN/END ---` in `%SystemRoot%\System32\drivers\etc\hosts`.
- **Explicit Known Gaps (NOT Passes — Backlog `P1-5`):**
  1. **IPv4-only (`0.0.0.0`):** Does **not** write IPv6 `:: <domain>` entries (dual-stack / IPv6 destinations can bypass).
  2. **No `DnsFlushResolverCache()` call:** Cached DNS entries in the Windows DNS Client service may persist until TTL expiry.
  3. **DNS-over-HTTPS (DoH) / browser bypass:** Modern Chrome/Edge/Firefox with Secure DNS (DoH) can bypass OS `hosts` resolution completely unless managed browser policies or a Windows Filtering Platform (WFP) callout/filter are enforced.

### 2.2 Application Restriction (`crates/enforcement-app`)
- **Implemented Mechanism:** 5-second background polling loop (`spawn_blocking`) enumerating running processes via `sysinfo::System::refresh_processes(ProcessesToUpdate::All, true)` and calling `process.kill()` when `process.exe().file_name()` matches a lowercase blocked filename. Protects `20` critical Windows OS & self executables (`PROTECTED_SYSTEM_EXECUTABLES`: `lsass.exe`, `csrss.exe`, `svchost.exe`, `explorer.exe`, `veyonix-agent.exe`, etc.) plus PID `0`/`4`/self.
- **Explicit Known Gaps:** Filename-only matching (renaming an `.exe` bypasses matching); up to 5-second launch-to-kill window; **no** SHA-256 executable hash enforcement, **no** Authenticode publisher enforcement, **no** kernel/minifilter or AppLocker/WDAC execution prevention.

### 2.3 Focus Mode (`crates/enforcement-focus`)
- **Implemented Mechanism:** Local-time `HH:MM` window evaluation (including overnight midnight-crossing windows, `allow_weekends`, and one-shot UTC `expires_at`), delegating domain blocking to an isolated `# --- VEYONIX-FOCUS-MANAGED BEGIN/END ---` hosts block (never clobbering permanent global `VEYONIX-MANAGED` entries) and app blocking to a delegate `AppBlockEnforcer`.
- **Confirmed & Remediated Preflight Defect — `T0M7-PREFLIGHT-002` (P1 — High):**
  - `FocusModeEnforcer::spawn_monitor` (`enforcer.rs:99-125`) previously activated scheduled focus rules without setting `guard.had_website_rules` / `guard.had_app_rules`, causing a subsequent `DISABLE_FOCUS_MODE` / `apply(&[])` to skip `website.rollback()` and `app.rollback()`, leaving focus hosts blocks and app kills permanently stuck active!
  - Remediated by extracting `reconcile_monitor_tick()` to synchronize delegation flags cleanly on activation/deactivation and skipping empty hosts writes. Added deterministic regression test `scheduled_activation_followed_by_disable_rolls_back_focus_hosts_entries`.
- **Remaining Focus Mode Limitation (`T0M7-PREFLIGHT-006`):** Policy-backed `focus_mode` rules survive service restarts via `latest_policy` cache, whereas ad-hoc C2 `ENABLE_FOCUS_MODE` overrides are applied in memory only and clear upon service restart.

### 2.4 USB Mass Storage Restriction (`crates/enforcement-usb`)
- **Implemented Mechanism:** Toggles `HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR\Start` between `3` (Manual/Allow) and `4` (Disabled/Block). Requires live Windows validation for already-mounted vs newly-inserted USB devices.

## 3. Live Windows 10 & Windows 11 Test Matrix (`BLOCKED`)

| Capability | Windows 10 | Windows 11 | Notes |
|---|---|---|---|
| Website hosts-file apply / refresh / persist / remove | `BLOCKED` | `BLOCKED` | IPv4 hosts only; IPv6/DoH/DNS-flush documented as known gaps |
| Policy cryptographic signature verification | `NOT IMPLEMENTED` | `NOT IMPLEMENTED` | Transport TLS + JWT + SHA-256 ETag only |
| Application filename-match kill / allow / rename test | `BLOCKED` | `BLOCKED` | Filename-only via `sysinfo` 5s poll |
| Focus Mode activation / expiration / rollback / restart | `BLOCKED` | `BLOCKED` | Includes `T0M7-PREFLIGHT-002` fix; C2 override non-persistent across restart |
