# Tier 0M.5 — 06: Real Windows Policy Enforcement Qualification

**Mission ID:** `VEYONIX-T0M.5`  
**Workstream:** `C (Sections 4.1, 4.2, 4.3 & 4.4)`  
**Date:** `2026-12-28`  
**Status:** **`BLOCKED`** _(Control-plane policy creation/assignment/compilation VERIFIED; actual Windows endpoint enforcement BLOCKED by unavailable Windows VM)_  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Environment & Version Numbers

- **Control Plane Verified Locally:** Node `v22.24.0`, compiled `apps/backend/dist/server.js`, `PostgreSQL 18.6`, `Redis 8.0.6`, Vite `6.3.5`, `Chrome/150.0.7871.181`.
- **Rust Enforcement Crates Audited & Unit-Tested (`rustc 1.100.1`):**
  - `apps/agent/crates/enforcement-website/src/enforcer.rs` & `hosts.rs`
  - `apps/agent/crates/enforcement-app/src/monitor.rs` & `enforcer.rs`
  - `apps/agent/crates/enforcement-focus/src/lib.rs` & `enforcer.rs`
- **Windows Endpoint VM:** **UNAVAILABLE (`BLOCKED`)**

---

## 2. Test Objective

Verify the full control-plane-to-Windows-endpoint enforcement chain:
`Dashboard -> Backend API -> PolicyCompilerService -> PostgreSQL -> Delivery (HTTP/WS) -> Windows Agent -> Actual OS Enforcement (Website / App / Focus Mode) -> Telemetry Acknowledgement -> Dashboard Sync Status`.

---

## 3. Control-Plane Stages Verified Locally vs Endpoint Stages Blocked

| Chain Stage                                             | Evidence                                                                                                                                                                                                                                                     | Status                 |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------- |
| Dashboard -> API -> Compiler -> PostgreSQL              | Live Chromium E2E created `Exam Lab Web Restriction` (`ACTIVE`, `blockedDomains: ["distraction.example"]`, `blockedApps: ["calc.exe"]`), assigned to `ORGANIZATION`, compiled live SHA-256 `5ed614a2ad5804e3...`, displayed `COMPILED / PENDING AGENT SYNC`. | **VERIFIED**           |
| HTTP ETag / WebSocket Policy Delivery                   | Verified in `AgentV1Ed25519AndRealtime.e2e.test.ts` (`200` + ETag -> `304`).                                                                                                                                                                                 | **VERIFIED (Backend)** |
| **Website restriction on Windows (`hosts`)**            | Never executed against real `C:\Windows\System32\drivers\etc\hosts` or real Windows browsers.                                                                                                                                                                | **BLOCKED**            |
| **Application restriction on Windows (`sysinfo` kill)** | Non-Windows builds run a no-op stub (`monitor.rs:88-95`); real Win32 termination of a benign app (e.g., `notepad.exe`) never tested on Windows.                                                                                                              | **BLOCKED**            |
| **Focus Mode time window on Windows**                   | Isolated `VEYONIX-FOCUS-MANAGED` hosts rollback unit-tested in Rust; real Windows time-window activation, expiry, reboot persistence, and outage recovery never tested.                                                                                      | **BLOCKED**            |

---

## 4. Concrete Architectural & Enforcement Limitations Identified by Source Audit

Direct inspection of `apps/agent/crates/enforcement-website/src/enforcer.rs` and `apps/agent/crates/enforcement-app/src/monitor.rs` revealed concrete gaps that MUST be acknowledged honestly:

1. **IPv4-Only Hosts Injection (`enforcer.rs:109`):** `WebsiteFilterEnforcer::apply` writes ONLY `0.0.0.0 <domain>` and omits IPv6 `:: <domain>`. On dual-stack IPv6 Windows networks, `DnsClient` can still resolve `AAAA` records over the network despite the IPv4 hosts block.
2. **No Windows DNS Resolver Cache Flush:** Modifying `hosts` does not invoke `DnsFlushResolverCache()` (`ipconfig /flushdns`), nor does it close pre-existing browser HTTP/2 or QUIC sockets.
3. **DNS-over-HTTPS (DoH) Bypass:** Chrome, Edge, and Firefox with Secure DNS (DoH) enabled bypass `C:\Windows\System32\drivers\etc\hosts` entirely. Veyonix MUST NOT claim robust website blocking until managed browser DoH policies and/or Windows Filtering Platform (WFP) DNS/SNI filtering are added (detailed in Report `09_SECURITY_REMEDIATION_ASSESSMENT.md`).
4. **Application Block Polling Window (`monitor.rs:13-42`):** Uses periodic `sysinfo` polling (default interval, e.g., 5s) matching executable basenames (`file_name()`). While 20 protected OS/agent executables (`lsass.exe`, `csrss.exe`, `veyonix-agent.exe`, PID 0/4/self) are protected (`monitor.rs:56-73`), a user renaming a benign executable bypasses filename-only matching (hash/Authenticode/AppLocker/WDAC enforcement is not yet implemented).

---

## 5. Exact Reproducible Windows 11 VM Enforcement Procedure

On the enrolled disposable Windows 11 VM:

```powershell
# 1. Website restriction test (benign domain: example-blocked.test)
# Assign ACTIVE WEB_FILTERING policy blocking "example-blocked.test" in Dashboard
Start-Sleep -Seconds 15
Select-String -Path "$env:SystemRoot\System32\drivers\etc\hosts" -Pattern "VEYONIX-MANAGED|example-blocked.test"
ipconfig /flushdns
Resolve-DnsName example-blocked.test -Type A       # Expect 0.0.0.0
Resolve-DnsName example-blocked.test -Type AAAA    # Document IPv6 limitation!
# Test in Edge/Chrome with DoH disabled vs DoH enabled (document DoH bypass honestly)
# Remove policy -> verify VEYONIX-MANAGED block removed and DNS resolves normally

# 2. Application restriction test (harmless test app: notepad.exe / calc.exe)
# Assign ACTIVE APP_CONTROL policy blocking "notepad.exe"
Start-Process notepad.exe
Start-Sleep -Seconds 10
Get-Process notepad -ErrorAction SilentlyContinue  # Expect terminated
# Restart VeyonixAgent -> launch notepad.exe again -> confirm enforcement survives restart
# Unassign policy -> launch notepad.exe -> confirm allowed

# 3. Focus Mode test
# Trigger ENABLE_FOCUS_MODE (duration 180s) blocking "focus-test.example" and "notepad.exe"
# Verify VEYONIX-FOCUS-MANAGED exists alongside VEYONIX-MANAGED
# Restart service / reboot during window -> confirm focus policy reloads from cache
# Trigger DISABLE_FOCUS_MODE (or wait expiry) -> verify VEYONIX-FOCUS-MANAGED removed while VEYONIX-MANAGED remains intact
```

---

## 6. Pass/Fail Status & Limitations

- **Pass/Fail Status:** **`BLOCKED`** (end-to-end Windows enforcement not run; control-plane compiler & UI preview **PASS**).
- **Limitations:** Per Workstream C rules, simulated agents and mocked transports cannot verify real Windows endpoint enforcement.
