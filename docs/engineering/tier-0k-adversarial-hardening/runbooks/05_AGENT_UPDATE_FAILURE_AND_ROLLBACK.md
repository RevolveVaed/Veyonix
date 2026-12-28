# Runbook 05 — Agent Update Failure, Staged Rollout Halt & Rollback

**System:** Veyonix Windows Endpoint Agent & Rollout Control Plane (`device_update_rollouts`)

---

## 1. Rollout Ring Discipline

Never push a new agent release directly to 100% of an organization's fleet:

| Ring                  | Target Scope                                   | Soak Window             | Promotion Gate                                                |
| --------------------- | ---------------------------------------------- | ----------------------- | ------------------------------------------------------------- |
| Ring 0 (Canary)       | IT test devices (`canary` channel, 5–10 hosts) | ≥ 24 hours              | 100% healthy heartbeat, 0 SCM crashes, policy sync hash match |
| Ring 1 (Pilot Site)   | Single site/lab (≤ 10% fleet)                  | ≥ 48 hours              | < 1% failure rate, normal CPU/RAM/WAL queue metrics           |
| Ring 2 (Broad Stable) | Remaining sites/groups (`stable` channel)      | Staged 25% → 50% → 100% | Zero crash loops, stable WS connection count                  |

---

## 2. Detecting Update Failures

Monitor:

- Control plane dashboard & `/api/v1/organizations/:id/devices`: surge in `degraded` or `offline` heartbeats after rollout start.
- Device command history (`UPDATE_AGENT`) and agent logs (`crate::updater::UpdateError` variants):
  - `InvalidManifestSignature` / `UntrustedSigningKey` / `RevokedSigningKey` / `UntrustedPublisher` → cryptographic verification failed (halt rollout immediately; investigate tampering or key mismatch!).
  - `ChecksumMismatch` → artifact corruption or CDN mismatch (halt rollout; compare SHA-256 against offline build summary).
  - `DowngradeRejected` / `BelowMinimumSupportedVersion` → manifest version `<=` running version or incompatible baseline.
  - `ManifestExpired` → manifest `expiresAt` passed; re-sign fresh manifest.
- Windows Event Viewer (`Application` / `System` logs for `VeyonixAgent` service exit codes: `ServiceSpecific(1)` fatal error, `ServiceSpecific(2)` intentional C2 restart).

---

## 3. Emergency Rollout Halt

1. Immediately pause/cancel the rollout record in PostgreSQL / release admin tool so no additional endpoints receive the release from `/api/v1/agent/updates/check`.
2. Inspect affected endpoints via `GET_AGENT_STATUS` and `COLLECT_DIAGNOSTICS` C2 commands (redacted diagnostics include `agentVersion`, `policyHash`, `uptimeSecs`, `wsConnected`, zero secrets).

---

## 4. Endpoint Rollback Procedure

Veyonix enforces **strict anti-downgrade protection** (`new_version <= current_version` is rejected by `crate::updater`) so an attacker cannot trick an endpoint into installing an older vulnerable agent.

Therefore, recovery uses one of two safe paths:

1. **Automatic Local Staging Rollback (during failed install):** `crate::updater::apply_staged_update_with_rollback` and `crate::updater::RollbackJournal` preserve the pre-update binary snapshot and restore it atomically if the new process fails post-install health checks (`UpdateError::ActivationFailedRolledBack`).
2. **Forward-Fix Release (`X.Y.(Z+1)`) — Preferred Fleet Recovery:**
   - Revert the offending commit in source control, bump patch version (`X.Y.(Z+1)`), run full CI + Windows signing (Runbook 04), and roll out `X.Y.(Z+1)` to affected rings.
3. **Out-of-Band Local Emergency Recovery (if agent service cannot reach control plane):**
   - On the affected Windows endpoint (elevated Administrator / GPO / Intune), first resolve the installed ProductCode for `UpgradeCode = {9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}` (defined in `apps/agent/installer/windows/veyonix-agent.wxs`), uninstall, and install the known-good signed MSI:
     ```powershell
     Stop-Service VeyonixAgent -Force
     $prod = Get-CimInstance Win32_Product | Where-Object { $_.Name -eq "Veyonix Endpoint Agent" }
     if ($prod) { msiexec /x $prod.IdentifyingNumber /qn }
     msiexec /i "\\fileserver\veyonix\veyonix-agent-<KNOWN_GOOD>.msi" /qn /l*v "C:\ProgramData\Veyonix\logs\msi-rollback.log"
     Start-Service VeyonixAgent
     Get-Service VeyonixAgent
     ```
   - Verify `C:\ProgramData\Veyonix\data` (DPAPI-protected identity & sled DB) was preserved so the device resumes authentication without re-enrollment.
