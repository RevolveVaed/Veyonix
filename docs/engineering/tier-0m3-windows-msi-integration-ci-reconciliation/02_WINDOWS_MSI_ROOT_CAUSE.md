# Tier 0M.3 — Failure A: Windows MSI Inspection Root Cause

**Failed Job:** `Rust Agent (windows-latest)` — Job ID `160987621735`
**URL:** https://github.com/Vaedshukla/Veyonix-/actions/runs/52065364936/job/160987621735
**Failed Step:** Step 9 — `Build and inspect unsigned Windows x64 MSI test artifact (Windows)` (`05:57:42Z` -> `06:01:33Z`, exit code `1`)
**Affected File:** `.github/workflows/ci.yml`

---

## 1. Confirmed Facts From Run #12

1. Steps 1–8 **all passed** on `windows-latest`:
   - Rust formatting (`cargo fmt --all -- --check`)
   - Workspace check (`cargo check --workspace --all-targets --locked`)
   - Workspace tests (`cargo test --workspace --locked`)
   - Strict Clippy (`cargo clippy --workspace --all-targets --locked -- -D warnings`)
   - Pinned WiX Toolset `v4.0.6` and `WixToolset.Util.wixext/4.0.6` installation
2. Inside Step 9, `.\apps\agent\installer\windows\build-and-sign-msi.ps1 -Version "0.1.0" -BuildUnsigned` **succeeded**:
   - Release-mode `x86_64-pc-windows-msvc` binary compiled cleanly.
   - WiX v4 built `veyonix-agent-0.1.0-x64.msi` cleanly and its SHA-256 hash printed (`UNSIGNED_MSI_SHA256=...`).
3. `WindowsInstaller.Installer` COM `OpenDatabase` **succeeded**.
4. Failure occurred on the **first** call to `Query-MsiTable` (`.github/workflows/ci.yml` line 396 at `d7a9223`):
   ```text
   Exception calling "InvokeMember" with "5" argument(s):
   "OpenView,Sql"
   ```

---

## 2. Exact Root Cause Analysis

### Primary Defect — Unsupported SQL `IN (...)` Operator in Windows Installer MSI SQL

Line 396 of `.github/workflows/ci.yml` executed:

```sql
SELECT Property, Value FROM Property WHERE Property IN ('ProductName','ProductVersion','Manufacturer','UpgradeCode')
```

- **Windows Installer's embedded MSI SQL grammar does NOT support the `IN (...)` operator.**
- Per Microsoft's Windows Installer SQL Syntax specification, string comparisons in `WHERE` clauses are strictly restricted to `=` and `<>` combined via `AND` / `OR` (plus `IS NULL` / `IS NOT NULL`), and Microsoft recommends backtick-quoting table and column identifiers (`` `Property` ``, `` `Value` ``, `` `File` ``, `` `ServiceInstall` ``).
- When `Database.OpenView(sql)` parses `WHERE Property IN (...)`, `msi.dll` returns `ERROR_BAD_QUERY_SYNTAX`, surfaced through Windows Installer's COM `IDispatch` automation interface as `"OpenView,Sql"` (identifying the failing method `OpenView` and invalid parameter `Sql`).

### Why `InvokeMember` Remains Required Under PowerShell 7 (`pwsh`)

- On `windows-latest`, GitHub Actions executes `shell: pwsh` (PowerShell 7 on .NET 8+).
- Unlike legacy Windows PowerShell 5.1, PowerShell 7's Extended Type System does not expose dynamic methods on the typeless `WindowsInstaller.Installer` `System.__ComObject` wrapper — calling `$installer.OpenDatabase(...)` directly fails with `Method invocation failed because [System.__ComObject] does not contain a method named 'OpenDatabase'`.
- Therefore, routing COM invocations through a clean, strongly typed helper (`Invoke-ComMethod` / `Get-ComProperty`) using explicit `[System.Reflection.BindingFlags]::InvokeMethod` and `[System.Reflection.BindingFlags]::GetProperty` is the documented, reliable PowerShell 7 strategy (as already demonstrated by `OpenDatabase` succeeding in Run #12).

### Secondary Defects Identified & Hardened in the Same Block

1. **Unclosed COM Views & File Lock Risk:** The original script had no `try / finally` block around `$view`, `$rec`, `$db`, or `$installer`. Any query or assertion failure skipped `View.Close()` and leaked COM references (`Marshal::FinalReleaseComObject`), risking an open file lock on `veyonix-agent-0.1.0-x64.msi` before Step 10 (`veyonix-release-signer`).
2. **Missing Fail-Closed Assertions on `Property` Table:** The original script printed `$props` but never asserted that all four required properties (`ProductName`, `ProductVersion`, `Manufacturer`, `UpgradeCode`) existed and were non-empty (or that `ProductVersion == "0.1.0"`).
3. **Single-Row Array Unwrapping Bug:** In PowerShell, `return $rows` unwraps a 1-element array (as returned by `ServiceInstall`, which has 1 service `VeyonixAgent`) into a scalar string, causing `BUILD-METADATA.json` to emit a string instead of a JSON array for `services`.
4. **Weak Failure Diagnostics:** Raw COM exceptions did not identify which MSI table or SQL query failed, nor did missing-file/missing-service assertions print what rows were actually found.
5. **Unquoted Identifiers & Loose String Binding Flags:** Identifiers were unquoted and binding flags/indices passed bare strings (`"InvokeMethod"`) and untyped `@($i)` rather than `[System.Reflection.BindingFlags]` and `@([int]$i)`.

---

## 3. Remediation Applied

- Replaced the invalid `WHERE Property IN (...)` query with Microsoft-recommended backtick-quoted MSI SQL:
  - `'SELECT `Property`, `Value`FROM`Property`'` (filtering and asserting the 4 required properties in PowerShell)
  - `'SELECT `FileName`FROM`File`'`
  - `'SELECT `Name`, `Arguments`, `StartType`FROM`ServiceInstall`'`
- Encapsulated COM calls in `Invoke-ComMethod`, `Get-ComProperty`, and `Release-ComObject` with explicit `BindingFlags`, `[System.IO.Path]::GetFullPath($msi.Path)`, deterministic `try / finally` view closure (`View.Close()`), and `Marshal::FinalReleaseComObject` + GC finalizer flush.
- Preserved array semantics (`return ,$rows.ToArray()` and `@(...)`) and added fail-closed assertions for all 4 `Property` entries (`ProductName`, `ProductVersion == 0.1.0`, `Manufacturer`, `UpgradeCode`), both `File` entries (`veyonix-agent.exe`, `agent.toml`), and `ServiceInstall` (`VeyonixAgent`, `run --service`) with contextual diagnostics.
