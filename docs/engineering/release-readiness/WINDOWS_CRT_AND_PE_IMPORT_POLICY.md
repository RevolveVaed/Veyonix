# Veyonix Windows CRT Linkage & PE Import Validation Policy (`DEF-T0M24-001`)

**Status:** Mandatory CI Release Gate  
**Introduced:** `VEYONIX-T0M.25`  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Rationale & Incident Evidence

During native clean-client qualification on **Microsoft Windows 11 Enterprise Evaluation `26H2` (`10.0.26300.9457`, `ProductType == 1`)** in `VEYONIX-T0M.24`, installation of `veyonix-agent-0.1.0-x64.msi` failed deterministically at `Q01` (`msiexec /i` exit `1603`, `Error 1920: Service 'VeyonixAgent' failed to start`).

Forensic verification proved:

- `C:\Windows\System32\vcruntime140.dll` is **not** present on a clean Windows 11 client installation.
- Direct execution of `veyonix-agent.exe --help` terminated immediately with **`0xC0000135` (`STATUS_DLL_NOT_FOUND`)**.
- PE32+ import-table parsing confirmed **`VCRUNTIME140.dll`** was dynamically imported by default `x86_64-pc-windows-msvc` linkage.
- GitHub-hosted `windows-latest` CI runners (`RG-08`) masked this defect because Visual Studio and the Microsoft Visual C++ Redistributable are pre-installed on hosted runners.

---

## 2. Policy Rules

1. **Static MSVC CRT Linkage Required:** `apps/agent/.cargo/config.toml` MUST configure `[target.x86_64-pc-windows-msvc] rustflags = ["-C", "target-feature=+crt-static"]` so `veyonix-agent.exe` and `veyonix-release-signer.exe` are self-contained on clean Windows 10/11 clients without requiring external Visual C++ Redistributable installation.
2. **Packaged MSI Binary Gate in CI:** Every Windows CI build MUST extract the **actual packaged executable** from `veyonix-agent-<version>-x64.msi` and validate its PE32/PE32+ import table via `scripts/windows/release/Test-PeRuntimeImports.ps1 -MsiPath <msi>`.
3. **Forbidden Dynamic Runtime Imports (Fail Closed):**
   - `VCRUNTIME140*.dll` (`^vcruntime\d+(_\d+)?d?\.dll$`)
   - `MSVCP140*.dll` (`^msvcp\d+(_\d+)?(_[a-z0-9_]+)?d?\.dll$`)
   - Legacy `MSVCR*.dll` (`^msvcr\d+d?\.dll$`)
   - `CONCRT140*.dll`, `VCOMP140*.dll`, `VCCORLIB140*.dll`, `MFC140*.dll`
   - Debug UCRT (`ucrtbased.dll`)
4. **Permitted Windows Inbox APIs:** Standard Windows 10/11 inbox OS DLLs (`kernel32.dll`, `advapi32.dll`, `ntdll.dll`, `crypt32.dll`, `bcrypt.dll`, `bcryptprimitives.dll`, `ws2_32.dll`, `user32.dll`, `shell32.dll`, `oleaut32.dll`, `pdh.dll`, `psapi.dll`, `powrprof.dll`, `wtsapi32.dll`, `ucrtbase.dll`, and `api-ms-win-*` API sets) remain permitted.
5. **Fail-Closed Parser Invariant:** Any missing, empty, truncated, non-PE, or malformed binary MUST fail the CI gate with a non-zero exit code without relying on Visual Studio (`dumpbin.exe`).
