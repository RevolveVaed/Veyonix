# VEYONIX T0M.21 — Native Windows Client Qualification & RG-09 Readiness Report

- **Mission ID:** `VEYONIX-T0M.21`
- **Repository:** `RevolveVaed/Veyonix` (SHA-256 Git object format, public, personal `User` owner)
- **Working Branch:** `feat/t0m21-native-windows-client-qualification`
- **Starting `main` SHA:** `2b299efc095e099a58e66bb045363c6927e4eb4c37728a2c6e04e3daaf848574`
- **Final `main` SHA:** `2b299efc095e099a58e66bb045363c6927e4eb4c37728a2c6e04e3daaf848574` (unchanged — PR remains unmerged for owner review)
- **Final Engineering Verdict:** **`T0M.21 BLOCKED — CLIENT VM OR LICENSING PREREQUISITE UNAVAILABLE`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

> **Integrity & Anti-Substitution Notice:** No disposable, licensed native Windows 10 22H2 ESU (`ProductType: 1`) or Windows 11 (`ProductType: 1`) client VMs exist in the accessible local or cloud environment, and provisioning paid cloud VMs or Microsoft ESU licenses is explicitly outside authorization. Accordingly, **Phase 4 (Windows 10 ESU execution)** and **Phase 5 (Windows 11 client execution)** were NOT simulated or substituted with Windows Server (`ProductType: 3`), **`RG-09` remains `PENDING`**, and all independent engineering readiness work (official December 2026 lifecycle/ESU verification, exact `main` MSI artifact verification, fail-closed client OS/ESU harness controls, cross-platform RG-09 report verifier, regression tests, and a costed disposable client lab proposal) was completed and verified.

---

## 1. Mission ID, Final Verdict & Live `main` Baseline

- **Mission ID:** `VEYONIX-T0M.21`
- **Verdict:** **`T0M.21 BLOCKED — CLIENT VM OR LICENSING PREREQUISITE UNAVAILABLE`**
- **Starting & Final `origin/main` SHA:** `2b299efc095e099a58e66bb045363c6927e4eb4c37728a2c6e04e3daaf848574`
- **Merged Predecessors Confirmed:**
  - PR #8 (`MERGED` `2026-12-30T07:11:35Z`, merge SHA `56362d7e8896155d96cd4f7f4d05db1dc8b8d5e83992dbda7f49f782bf2b0f22`, `RG-08` post-merge `workflow_dispatch` Run `52702172006` 22/22 `PASS`)
  - PR #9 (`MERGED` `2026-12-30T07:35:04Z`, merge SHA `2b299efc095e099a58e66bb045363c6927e4eb4c37728a2c6e04e3daaf848574`, closing `RG-08` in `T0M10_RELEASE_GATE_MATRIX.md`)
- **Post-Merge CI on Current `main` (`2b299efc...`):**
  - `Veyonix CI` Run [`52704181860`](https://github.com/RevolveVaed/Veyonix/actions/runs/52704181860): **9/9 `completed / success`**
  - `Supply-Chain SBOM & Provenance Qualification` Run [`52704181772`](https://github.com/RevolveVaed/Veyonix/actions/runs/52704181772): **2/2 `completed / success`** (Attested Artifact `18220469354`, ZIP SHA-256 `97ce4e77c0bc471ffdd9eb1c6cb9696d5cc36d533c6b2bced805c07983a6b579`)
- **`main` Branch Protection (`RG-02`):** Intact (`protected: true`, `strict: true`, `enforce_admins: true`, 9 mandatory checks pinned to `app_id: 15368`, `allow_force_pushes: false`, `allow_deletions: false`, `rulesets: 0`).

---

## 2. Declared RG-09 Client Matrix & Official Microsoft Lifecycle Verification (December 30, 2026)

### 2.1 Official Microsoft References Consulted

1. Microsoft Learn — _Supported versions of Windows client_ (`https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client`)
2. Microsoft Support — _Windows 10 support has ended on October 14, 2025_ (`https://support.microsoft.com/en-us/windows/deployment/updates-lifecycle/windows-10-support-has-ended-on-october-14-2025`)
3. Microsoft Learn — _Extended Security Updates (ESU) program for Windows 10_ (`https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates`)
4. Microsoft Learn — _Windows 10 Extended Security Updates in Azure Virtual Desktop (AVD)_

### 2.2 Required Windows 10 Client Target (Section 3.1)

| Attribute                        | Verified Requirement (as of December 30, 2026)                                                                                                                                                                                                                                                                                                                                       |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Target Version & Build           | **Windows 10, version `22H2`**, OS build **`10.0.19045`** (`ProductType == 1`)                                                                                                                                                                                                                                                                                                       |
| Mainstream End of Support        | Ended **October 14, 2025** — an ordinary Windows 10 22H2 image is **OUT OF SUPPORT**                                                                                                                                                                                                                                                                                                 |
| Eligible Commercial ESU Editions | **Windows 10 Enterprise**, **Windows 10 Education**, or commercially managed **Windows 10 Pro** (Home / Consumer ESU is NOT applicable to commercial/MDM/enterprise deployments)                                                                                                                                                                                                     |
| Current ESU Program Window       | **Commercial ESU Year 2** (`2026-10-14` – `2027-10-12`); Year 3 runs `2027-10-13` – `2028-10-10`                                                                                                                                                                                                                                                                                     |
| Licensing Prerequisite           | **Either:** (a) Commercial Volume Licensing / CSP / EA MAK Year 1 (`$61`) + Year 2 (`$122`) cumulative (`$183`/device) activated via `SoftwareLicensingProduct` ESU add-on (`LicenseStatus == 1`), **OR** (b) **Azure Virtual Desktop (AVD)** / **Windows 365 Cloud PC** session host running Windows 10 22H2 where ESU entitlement is included natively at no additional ESU charge |
| Verification Rule                | Installed ESU Licensing Preparation Package KB alone is **INSUFFICIENT**; activation/ESU entitlement and current cumulative security updates must be verified without exposing product keys                                                                                                                                                                                          |
| Current T0M.21 Status            | **BLOCKED — NO LICENSED WINDOWS 10 22H2 ESU VM AVAILABLE**                                                                                                                                                                                                                                                                                                                           |

### 2.3 Required Windows 11 Client Targets (Section 3.2)

Per `T0M10_RELEASE_GATE_MATRIX.md` and `T0M10_WINDOWS_RUNTIME_QUALIFICATION.md`, the declared Windows 11 matrix spans build families `26300` (primary GA), `26200` (secondary supported), and `26100` (institutional Enterprise/Education LTS):

| Windows 11 Target                            | Build Family | GA Date      | Home / Pro End of Updates               | Enterprise / Education End of Updates    | Valid as of `2026-12-30`?                                                  |
| -------------------------------------------- | ------------ | ------------ | --------------------------------------- | ---------------------------------------- | -------------------------------------------------------------------------- |
| **Windows 11 26H2** (Primary)                | `10.0.26300` | `2026-09-29` | `2028-10-10`                            | `2029-10-09`                             | **YES** (Pro / Ent / Edu)                                                  |
| **Windows 11 25H2** (Secondary)              | `10.0.26200` | `2025-09-30` | `2027-10-12`                            | `2028-10-10`                             | **YES** (Pro / Ent / Edu)                                                  |
| **Windows 11 24H2** (Enterprise / Education) | `10.0.26100` | `2024-10-01` | **ENDED `2026-10-13` (OUT OF SUPPORT)** | `2027-10-12` (`LTSC 2024`: `2029-10-09`) | **ONLY Enterprise / Education / LTSC** — Home/Pro **REJECTED fail-closed** |

- **Current T0M.21 Status:** **BLOCKED — NO DISPOSABLE WINDOWS 11 CLIENT VM AVAILABLE** (preserve full required matrix unless owner explicitly scopes down build families via authorized ADR).

---

## 3. Non-Destructive Infrastructure Discovery (Phase 2)

Read-only inspection of the Kali Linux workstation and CLI environment established:

| Resource / Tool                 | Observed Read-Only State                                                                  | Suitability for RG-09                                                                                                                      |
| ------------------------------- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| CPU / Virtualization            | AMD Ryzen 7 7435HS (16 threads, AMD-V, `/dev/kvm` present)                                | Hardware supports KVM, but hypervisors are not installed                                                                                   |
| Memory                          | `31 GiB` total (`22 GiB` available)                                                       | Sufficient RAM if storage & hypervisor existed                                                                                             |
| Root Storage (`/dev/nvme0n1p6`) | `101 GiB` total, `54 GiB` used, **`42 GiB` available**                                    | **INSUFFICIENT** for clean Windows 10 + Windows 11 VM images, ISOs & snapshots (~120–160 GiB needed) without touching protected partitions |
| Local Hypervisors / Containers  | `virsh`, `qemu-system-x86_64`, `VBoxManage`, `vmrun`, `docker`, `podman` — **ALL ABSENT** | No local VM runtime installed                                                                                                              |
| Existing Local VM Images / ISOs | Zero `.qcow2`, `.vdi`, `.vmdk`, `.vhdx`, or Windows ISO files under `/home/vaed`          | None available                                                                                                                             |
| Cloud CLIs / Subscriptions      | `az`, `aws`, `gcloud`, `terraform` — **ALL ABSENT**                                       | No authenticated cloud subscription or existing disposable cloud VMs                                                                       |
| Protected Local Storage & OS    | Internal disks, EFI, user Windows partition, and USB storage **NOT ACCESSED OR MODIFIED** | Strictly preserved per Section 4 & Section 12                                                                                              |

---

## 4. Exact Approved `main` Qualification Artifact (Phase 3)

Downloaded and independently verified from merged `main` (`2b299efc...`) into `/tmp/veyonix-t0m21-main-msi/` (zero workspace contamination):

| Field                    | Verified Value                                                                                                                                                           |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Source Commit SHA        | `2b299efc095e099a58e66bb045363c6927e4eb4c37728a2c6e04e3daaf848574`                                                                                                       |
| Workflow Run / Job       | `Veyonix CI` Run `52704181860` / Job `163110524166` (`Rust Agent (windows-latest)`, `9/9 success`)                                                                       |
| Artifact Name / ID       | `veyonix-agent-windows-x64-unsigned-msi` / `18220424640` (`3,238,049` bytes)                                                                                             |
| Artifact ZIP SHA-256     | `a4f9fcc96516b1fe31e68f088deada7c33039e05a7e453e87037e183fc3feaee`                                                                                                       |
| MSI Filename & Size      | `veyonix-agent-0.1.0-x64.msi` (`3,477,504` bytes)                                                                                                                        |
| **Exact MSI SHA-256**    | **`c542ca40d6ef09e590928f9fc96e6057f9c04c96d1ecbb9e095993b4fa254e75`**                                                                                                   |
| Product Identity         | `ProductName: Veyonix Endpoint Agent`, `ProductVersion: 0.1.0`, `Manufacturer: Veyonix Engineering`, `UpgradeCode: {9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}`, `WiX: 4.0.6` |
| Classification & Warning | `UNSIGNED_DEV_ARTIFACT` — `NOT FOR PRODUCTION DEPLOYMENT`                                                                                                                |
| Supply-Chain Provenance  | `Supply-Chain` Run `52704181772`, Attested Artifact `18220469354` (ZIP SHA-256 `97ce4e77c0bc471ffdd9eb1c6cb9696d5cc36d533c6b2bced805c07983a6b579`)                       |

> **Cross-Platform Parity Rule:** Both the Windows 10 22H2 ESU run and all Windows 11 client runs MUST execute against the exact same `main` MSI SHA-256 (or the latest post-merge `main` MSI SHA-256 after this PR merges) and pass `Verify-ClientQualificationReports.ps1 -ExpectedMsiSha256 <SHA256>`.

---

## 5. Independent Engineering Hardening Completed in T0M.21

While native client VMs remain externally blocked, T0M.21 eliminated two real RG-09 client-qualification audit blind spots discovered during Phase 0 script review:

1. **Hardened Client OS, Licensing & ESU Assessment (`scripts/windows/qualification/Invoke-VeyonixWindowsQualification.ps1`, schema `1.3.0`):**
   - Added `Get-WindowsClientSupportAssessment` enforcing December 2026 official Microsoft support rules: rejects `ProductType != 1` (Windows Server), rejects out-of-support **Windows 11 24H2 (`26100`) Home/Pro** (EOS `2026-10-13`), rejects pre-24H2 Windows 11 builds, rejects unlicensed clients, and rejects Windows 10 22H2 (`19045`) without commercial edition eligibility + active ESU entitlement (never accepting an installed KB alone).
   - Added zero-secret `Get-HostOsAuditMetadata` recording `displayVersion`, `ubr`, `fullBuild`, `editionId`, `licensingStatus` (non-secret `LicenseStatus` enum only — **zero product key or `PartialProductKey` access**), `esuAddonLicensed`, `supportedClientSku`, and `supportAssessment`.
   - Updated `Build-QualificationSummary` so unsupported or unlicensed client OS runs emit `CLIENT_OS_UNSUPPORTED_OR_UNLICENSED` (`satisfiesWindows10Or11ClientGate: false`) instead of falsely claiming `CLIENT_RUNTIME_QUALIFIED`, while preserving `HOSTED_SERVER_RUNTIME_PASSED_CLIENT_PENDING` on Windows Server CI.
2. **Fail-Closed Cross-Platform RG-09 Verifier (`scripts/windows/qualification/Verify-ClientQualificationReports.ps1`):**
   - Independently validates Windows 10 22H2 ESU + one or more Windows 11 client qualification JSON reports against all Section 8 Phase 6 invariants: valid JSON, zero secret patterns, `ProductType == 1`, independent OS/edition/ESU re-verification (resistant to self-declared JSON spoofing), identical `msiArtifact.sha256` across platforms matching `-ExpectedMsiSha256`, exact `UpgradeCode`, `allowPreClean == false`, `cleanupGuaranteed == true`, `releaseClassification == "NOT FOR PRODUCTION DEPLOYMENT"`, and 22/22 `Q01`–`Q22` `PASS`.
3. **Comprehensive Regression Coverage:**
   - Extended `scripts/windows/qualification/Test-QualificationHarness.ps1` (**15/15** cross-platform cases on Linux `pwsh 7.6.6`, **18/18** on genuine Windows under both `powershell.exe` 5.1 and `pwsh.exe` 7).
   - Extended `apps/agent/crates/veyonix-agent/src/main.rs` (PS 5.1 AST parsing for all 7 `.ps1` scripts including `Verify-ClientQualificationReports.ps1`) and `apps/backend/tests/unit/security/SupplyChainAndReleaseVerification.test.ts` (7/7 tests).

---

## 6. Windows 10 & Windows 11 Execution Matrix (Current Status)

| Field                        | Windows 10 22H2 ESU                                                   | Windows 11 Client (26H2 / 25H2 / 24H2-Ent)                            |
| ---------------------------- | --------------------------------------------------------------------- | --------------------------------------------------------------------- |
| Execution Status             | **BLOCKED — NOT EXECUTED** (no licensed ESU VM)                       | **BLOCKED — NOT EXECUTED** (no client VM)                             |
| Target Version / Build       | `22H2` / `10.0.19045` (`ProductType: 1`)                              | `26H2` (`26300`) primary; `25H2` (`26200`) / `24H2` Ent/Edu (`26100`) |
| Edition / Licensing          | Commercial Enterprise / Education / managed Pro + Year 2 ESU (or AVD) | Licensed Pro / Enterprise / Education (`24H2`: Ent/Edu/LTSC only)     |
| Prepared `main` MSI SHA-256  | `c542ca40d6ef09e590928f9fc96e6057f9c04c96d1ecbb9e095993b4fa254e75`    | `c542ca40d6ef09e590928f9fc96e6057f9c04c96d1ecbb9e095993b4fa254e75`    |
| Report SHA-256 / Artifact ID | `N/A — PENDING EXECUTION`                                             | `N/A — PENDING EXECUTION`                                             |
| `Q01`–`Q22` Results          | `0/22 executed` (`PENDING`)                                           | `0/22 executed` (`PENDING`)                                           |
| Cleanup Verification         | `PENDING`                                                             | `PENDING`                                                             |

---

## 7. Disposable Windows Client Lab Proposal (Owner Authorization Required)

Because provisioning paid cloud resources or Microsoft ESU licenses is unauthorized without explicit owner approval, no resources were created. Below is the minimal, cost-controlled, licensing-compliant disposable lab proposal to close **RG-09**:

| Parameter                            | Option A (Recommended): Azure Virtual Desktop (AVD) Disposable Lab                                                                                                                                                                                                                           | Option B: Isolated Local KVM Lab on Dedicated External/Secondary NVMe                                                                             |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Provider**                         | Microsoft Azure (isolated ephemeral Resource Group `rg-veyonix-rg09-qual`)                                                                                                                                                                                                                   | Local Kali host (`AMD Ryzen 7 7435HS`, AMD-V `/dev/kvm`, `31 GiB` RAM)                                                                            |
| **VM SKU / Sizing**                  | `Standard_D4s_v5` (`4 vCPU`, `16 GiB RAM`, `128 GiB` Premium/Standard SSD per VM)                                                                                                                                                                                                            | `4 vCPU`, `8 GiB RAM`, `64 GiB` qcow2 + TPM 2.0 (`swtpm`) + OVMF UEFI per VM (`>= 180 GiB` dedicated disk)                                        |
| **Windows 10 Image & ESU Licensing** | Azure Marketplace `MicrosoftWindowsDesktop:windows-10:win10-22h2-avd-g2` (or `win10-22h2-ent-g2` in AVD host pool) — **Windows 10 22H2 ESU included at $0 additional ESU fee under AVD** with eligible M365 E3/E5, Windows Enterprise E3/E5, or Windows VDA license                          | Official Windows 10 22H2 Enterprise/Education ISO + **Commercial ESU Year 1 (`$61`) + Year 2 (`$122`) = `$183`/device** cumulative MAK activation |
| **Windows 11 Image & Licensing**     | Azure Marketplace Windows 11 `26H2` (`26300`) Enterprise/Pro + optional `25H2` (`26200`) & `24H2` Enterprise (`26100`) under same M365/Windows Enterprise/VDA entitlement                                                                                                                    | Official Windows 11 `26H2` (`26300`) Enterprise/Pro ISO + valid Windows 11 license (no activation bypass)                                         |
| **Expected Runtime**                 | `2–4 hours` total across both VMs (provision, Windows Update check, clean snapshot, Q01–Q22 execution, artifact export, teardown)                                                                                                                                                            | `3–5 hours` (ISO install, updates, snapshot, Q01–Q22, artifact export)                                                                            |
| **Estimated Cost Range**             | **Compute:** `~$0.192/hr` per `Standard_D4s_v5` (Linux base rate under AVD) × `2–3` VMs × `~3 hrs` ≈ **`$1.15–$2.00` compute** + `<$2` pro-rated managed disk/egress (total **`~$3–$5 USD`** if prerequisite M365/Windows VDA license already held; **$0 extra ESU fee**)                    | `$0` cloud compute, **PLUS `$183` commercial ESU Year 1+2 MAK** + Windows 10/11 license cost + dedicated `>= 250 GiB` external SSD                |
| **Network Isolation**                | Dedicated private VNet + NSG denying inbound internet (`RDP` only via Azure Bastion / JIT), outbound allowed strictly to Microsoft Update / licensing endpoints; **zero peering to production networks**; zero GitHub self-hosted runner credentials                                         | Isolated NAT-only virtual network; zero access to production networks, zero production keys                                                       |
| **Snapshot & Cleanup Plan**          | Take clean OS Disk Snapshot immediately post-update prior to MSI install; execute `Invoke-VeyonixWindowsQualification.ps1` without `-AllowPreClean`; export JSON reports + logs; delete entire ephemeral Resource Group `rg-veyonix-rg09-qual` immediately after report SHA-256 verification | Take qcow2 baseline snapshot post-update; run harness without `-AllowPreClean`; export reports + logs; destroy disposable VMs after verification  |

### Operator Execution & Verification Runbook (Once Lab Is Provisioned)

1. Download the approved MSI artifact from `main` (`Veyonix CI` Run `52704181860`, Artifact `18220424640`) and verify SHA-256 == `c542ca40d6ef09e590928f9fc96e6057f9c04c96d1ecbb9e095993b4fa254e75` (or the latest post-merge `main` MSI after this PR merges).
2. On the clean, snapshotted **Windows 10 22H2 ESU** VM (elevated PowerShell):
   ```powershell
   .\Invoke-VeyonixWindowsQualification.ps1 `
     -MsiPath .\veyonix-agent-0.1.0-x64.msi `
     -OutputReportPath .\windows10-client-qualification-report.json `
     -LogDir .\windows10-client-qualification-logs
   ```
3. On each clean, snapshotted **Windows 11** VM (`26H2` `26300`, and `25H2` `26200` / `24H2` Enterprise `26100` as required by the matrix), using the **exact same MSI SHA-256**:
   ```powershell
   .\Invoke-VeyonixWindowsQualification.ps1 `
     -MsiPath .\veyonix-agent-0.1.0-x64.msi `
     -OutputReportPath .\windows11-26h2-client-qualification-report.json `
     -LogDir .\windows11-26h2-client-qualification-logs
   ```
4. Verify cross-platform RG-09 completeness fail-closed before updating `T0M10_RELEASE_GATE_MATRIX.md`:
   ```powershell
   .\Verify-ClientQualificationReports.ps1 `
     -Win10ReportPath .\windows10-client-qualification-report.json `
     -Win11ReportPaths @(".\windows11-26h2-client-qualification-report.json") `
     -ExpectedMsiSha256 "c542ca40d6ef09e590928f9fc96e6057f9c04c96d1ecbb9e095993b4fa254e75" `
     -Win10EsuEvidenceMode AvdOrWindows365Entitled # or LicensedEsuAddon for MAK ESU
   ```

---

## 8. Updated Release Gate Matrix & Remaining External Blockers

| Gate ID | Category                                                         | Status      | Summary                                                                                                |
| ------- | ---------------------------------------------------------------- | ----------- | ------------------------------------------------------------------------------------------------------ |
| `RG-02` | Repository Protection (`main`)                                   | **`PASS`**  | Classic branch protection & 9 required checks intact                                                   |
| `RG-08` | DEF-026 Hosted Windows Server Runtime CI                         | **`PASS`**  | Post-merge `main` (`56362d7e...`) Run `52702172006` / Artifact `18219613827` 22/22 PASS                |
| `RG-15` | DEF-029 Hosted GitHub Artifact Attestations                      | **`PASS`**  | Post-merge `main` (`2b299efc...`) Run `52704181772` / Artifact `18220469354` 2/2 PASS                  |
| `RG-09` | **DEF-026 Live Windows 10/11 Client Qualification**              | **PENDING** | Blocked on authorized disposable Windows 10 22H2 ESU + Windows 11 client VM lab                        |
| `RG-11` | **DEF-027 Live Production KMS/HSM & Offline Root Custody**       | **PENDING** | Requires FIPS 140-2/3 PKCS#11 v3.0+ (`CKM_EDDSA`) HSM + air-gapped dual-custodian root ceremony        |
| `RG-13` | **DEF-028 Production EV Authenticode & Offline Release Signing** | **PENDING** | Requires commercial EV/OV code-signing cert + RFC 3161 timestamping + offline Ed25519 manifest signing |
| `RG-18` | Production Deployment Authorization                              | **BLOCKED** | Blocked by `RG-09`, `RG-11`, and `RG-13`; release remains **`NOT FOR PRODUCTION DEPLOYMENT`**          |

---

## 9. Security Boundaries & Safety Confirmations

- **Zero Secrets Exposed:** Secret scans across downloaded MSI metadata and all new scripts/docs confirmed zero private keys, tokens, or product keys.
- **No Unwanted Infrastructure / Cost Actions:** Zero paid cloud resources provisioned, zero Windows/ESU licenses purchased, zero cloud credentials created.
- **Local Workstation Strictly Preserved:** No modifications to Kali OS, internal disk partitions, EFI, personal Windows installation, USB media, primary SHA-256 clone, or original SHA-1 repository (`/home/vaed/Desktop/Veyonix/Veyonix-`).
- **Repository Governance Preserved:** `.github/workflows/*` untouched; `main` branch protection & 9 required checks untouched; PR remains open and unmerged for owner review.
