# Tier 0M.3 — Fix Implementation Summary

**Starting Local HEAD:** `d7a922308d168e5ca636c2724fdca46d21aba20b` (`fix(ci): build shared workspace dependencies before tests`)
**Published Remote HEAD:** `204a9d12a41f1579bc50891b7233c17e3183bdc8`
**Modified Source/CI File (Sole Code File Changed in Tier 0M.3):** `.github/workflows/ci.yml` (`+88 / -23` lines)

---

## 1. Preservation of Tier 0M.2 Workspace Dependency Fix (`d7a9223`)

Verified unchanged and intact in `.github/workflows/ci.yml`:

- `unit-tests`: `Generate Prisma client` -> `Build shared workspace packages` (`@veyonix/shared-types`, then `@veyonix/shared-config`) -> `Run unit tests` -> `Upload coverage`.
- `integration-tests` (both PG 17+Redis 7 and PG 18+Redis 8 legs): `Verify telemetry child partition hardening (DEF-004)` -> `Build shared workspace packages` (once) -> `Run integration tests` -> `Build backend for compiled-server E2E` (`pnpm --filter=@veyonix/backend build`, zero duplicate shared builds) -> `Run E2E tests` -> `Stop hardened Redis container (if: always())`.
- `build` (`needs: [lint, unit-tests]`) and `docker` (`needs: [build, integration-tests]`): dependency graph and security checks intact.

---

## 2. Tier 0M.3 Windows MSI Inspection Correction (`.github/workflows/ci.yml`, `rust-agent` Step 9)

### Changes Implemented

1. **Replaced unsupported MSI SQL `IN (...)` query** (`SELECT Property, Value FROM Property WHERE Property IN (...)`, which caused Windows Installer COM `OpenView,Sql`) with Microsoft-recommended backtick-quoted MSI SQL:
   - `'SELECT `Property`, `Value`FROM`Property`'` (filtering and validating `ProductName`, `ProductVersion`, `Manufacturer`, `UpgradeCode` in PowerShell)
   - `'SELECT `FileName`FROM`File`'`
   - `'SELECT `Name`, `Arguments`, `StartType`FROM`ServiceInstall`'`
2. **Encapsulated PowerShell 7 COM interop cleanly:**
   - Added `Invoke-ComMethod`, `Get-ComProperty`, and `Release-ComObject` using explicit `[System.Reflection.BindingFlags]::InvokeMethod`, `[System.Reflection.BindingFlags]::GetProperty`, `[System.IO.Path]::GetFullPath($msi.Path)`, `[int]0` (`msiOpenDatabaseModeReadOnly`), and `@([int]$i)` for `Record.StringData`.
3. **Guaranteed COM resource & MSI file-handle cleanup:**
   - Wrapped every `OpenView`/`Execute`/`Fetch` loop in `try / catch / finally` so `View.Close()` and `Marshal::FinalReleaseComObject($view)` (plus per-record release) always run even on failure.
   - Wrapped `OpenDatabase` and all table queries in an outer `try / finally` releasing `$db`, `$installer`, and invoking `[System.GC]::Collect()` + `[System.GC]::WaitForPendingFinalizers()` before Step 10 (`veyonix-release-signer`) accesses the MSI file.
4. **Strengthened fail-closed MSI assertions & diagnostics:**
   - Explicitly asserts all 4 required `Property` rows (`ProductName`, `ProductVersion`, `Manufacturer`, `UpgradeCode`) exist and are non-empty, plus `ProductVersion == "0.1.0"`.
   - Explicitly asserts non-empty `File` table containing `veyonix-agent.exe` and `agent.toml`, and non-empty `ServiceInstall` table containing `VeyonixAgent` and `run --service`, printing discovered rows on failure.
   - Uses `return ,$rows.ToArray()` and `@(...)` so single-row tables (`ServiceInstall`) remain JSON arrays in `BUILD-METADATA.json`.
   - Preserves SHA-256 calculation, unsigned artifact warning (`UNSIGNED_TEST_ARTIFACT` / `NOT FOR PRODUCTION DEPLOYMENT`), Step 10 Ed25519 release-signer CLI roundtrip, and Step 11 artifact upload unchanged.

---

## 3. Non-Modification Confirmations

- Zero application source files (`apps/backend/src/`, `apps/frontend/src/`, `apps/agent/crates/`, `apps/agent/installer/windows/`) modified.
- Zero migrations, Prisma schemas, lockfiles, tests, or security controls weakened or altered.
- All 9 Tier 0M.2 deliverables in `docs/engineering/tier-0m2-ci-workspace-build-fix/` remain byte-for-byte untouched.
- Pending local commit (at most one commit, no push): `fix(ci): repair windows MSI inspection and integration matrix` staging strictly `.github/workflows/ci.yml` and `docs/engineering/tier-0m3-windows-msi-integration-ci-reconciliation/`.
