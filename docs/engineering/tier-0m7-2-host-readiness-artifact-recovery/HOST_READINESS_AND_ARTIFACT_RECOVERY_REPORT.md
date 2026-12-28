# VEYONIX-T0M.7.2 — Host Readiness, GitHub Authentication & Windows Artifact Recovery Report

- **Mission ID:** `VEYONIX-T0M.7.2`
- **Date:** `2026-12-28` (`Asia/Kolkata`, UTC+05:30)
- **Target Repository:** `RevolveVaed/Veyonix` (`https://github.com/RevolveVaed/Veyonix`, Git object format `sha256`)
- **Working Clone:** `/home/vaed/.gemini/antigravity/brain/f3160688-e2ba-4d83-9dfb-b60eb870825a/scratch/revolvevaed-sha256-migration`
- **Branch:** `feat/hardening-and-roadmap`
- **HEAD (Verified Unchanged):** `c131a7bd4884e6a818a3abf4648dc1ac40ffce867c9a7a459c80c9fd3ff45930`
- **Destination `main` (Verified Unchanged):** `06ff464f1095e3990e03c9c26a55b07c4971097c50181bceff7c9de07e635e81`
- **Original SHA-1 Repository (`/home/vaed/Desktop/Veyonix/Veyonix-`):** Untouched (`91de6fb5b3a10e47284256800a629c3054292c2c`)
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## Final Verdict

**`STORAGE BLOCKED — EXTERNAL VOLUME REQUIRED`**

> **Scope clarification:** The hard physical gate blocking Windows 10/11 VM creation and ISO staging is insufficient root filesystem storage (`51.66 GiB` available vs. `~83.3 GiB` minimum / `>= 120 GiB` recommended on a dedicated `>= 256 GB` ext4 external SSD mounted at `/mnt/veyonix-vms`). Two concurrent interactive operator gates also remain before full host readiness and artifact recovery complete:
> 1. **KVM/libvirt installation (Section 3):** Requires interactive `sudo` in the operator's terminal **and** explicit operator review/approval of an unexpected core-OS upgrade surfaced by APT simulation (**10 core `systemd`/`udev` packages** upgrading `261.2-1 -> 262.2-1` plus **3 `libxml2` packages**, even under `--no-install-recommends`).
> 2. **GitHub CLI (`gh`) installation & authentication (Sections 4–7):** `gh` is not installed, requires interactive `sudo` to add GitHub's official signed APT repository (zero unrelated package upgrades — depends only on `git`), and requires interactive browser/device login by the owner as `RevolveVaed`. Because the CI Run #4 artifact is only `3,057,117` bytes (`~2.92 MiB`) and expires `2027-01-04T05:45:05Z`, the owner can safely install `gh`, authenticate, and recover/verify the Run #4 MSI into `~/veyonix-artifacts/run-4/` immediately, before attaching the external SSD.
>
> Native Windows 10/11 endpoint qualification has **NOT** passed or begun. No source changes, commits, pushes, merges, or deployments were performed.

---

## 1. Repository Integrity

All Section 1 repository integrity gates were independently re-verified read-only on `2026-12-28`:

| Check | Expected | Verified Live Output | Status |
|---|---|---|---|
| Target clone path | SHA-256 migration repo | `/home/vaed/.gemini/antigravity/brain/f3160688-e2ba-4d83-9dfb-b60eb870825a/scratch/revolvevaed-sha256-migration` | **PASS** |
| Remote `origin` | `RevolveVaed/Veyonix` | `https://github.com/RevolveVaed/Veyonix.git` (fetch & push) | **PASS** |
| Git object format | `sha256` | `sha256` | **PASS** |
| Active branch | `feat/hardening-and-roadmap` | `feat/hardening-and-roadmap` | **PASS** |
| Local `HEAD` | `c131a7bd4884e6a818a3abf4648dc1ac40ffce867c9a7a459c80c9fd3ff45930` | `c131a7bd4884e6a818a3abf4648dc1ac40ffce867c9a7a459c80c9fd3ff45930` | **PASS** |
| Remote `refs/heads/feat/hardening-and-roadmap` | `c131a7bd4884e6a818a3abf4648dc1ac40ffce867c9a7a459c80c9fd3ff45930` | `c131a7bd4884e6a818a3abf4648dc1ac40ffce867c9a7a459c80c9fd3ff45930` | **PASS** |
| Remote `refs/heads/main` | `06ff464f1095e3990e03c9c26a55b07c4971097c50181bceff7c9de07e635e81` | `06ff464f1095e3990e03c9c26a55b07c4971097c50181bceff7c9de07e635e81` | **PASS** |
| Tracked working-tree diff | Clean (`0` lines) | `git diff --stat` empty (`0` tracked changes; only local uncommitted Tier 0M.7.1 & Tier 0M.7.2 report folders under `docs/engineering/`) | **PASS** |
| Original SHA-1 repo (`/home/vaed/Desktop/Veyonix/Veyonix-`) | Untouched (`sha1`) | `HEAD = 91de6fb5b3a10e47284256800a629c3054292c2c`, object format `sha1` | **PASS** |

---

## 2. Host Resource Measurements

Re-measured directly via `df -hT`, `df -B1 /`, `lsblk -e7`, `findmnt -T /`, `free -h`, `lscpu`, `ls -l /dev/kvm`, `lsmod`, and `id` on `2026-12-28`:

| Resource | Live Measured Value | Assessment |
|---|---|---|
| Host OS | `Kali GNU/Linux Rolling`, `VERSION_ID="2026.3"`, `VERSION_CODENAME=kali-rolling` | Verified |
| Kernel | `Linux Tonnegth 7.2.15+kali-amd64 #1 SMP PREEMPT_DYNAMIC Kali 7.2.15-1kali1 (2026-11-03) x86_64` | Verified |
| CPU | `AMD Ryzen 7 7435HS` (`AuthenticAMD`, `16` online threads `0-15`, NUMA node0) | **PASS** |
| Hardware Virtualization | `AMD-V` enabled | **PASS** |
| KVM Device & Kernel Modules | `/dev/kvm` present (`crw-rw----+ 1 root kvm 10, 232`); `kvm` (`1540096`) and `kvm_amd` (`245760`) loaded | **PASS** |
| Memory | `31 GiB` total, `10 GiB` used, `15 GiB` free, `6.1 GiB` buff/cache, **`20 GiB` available** | **PASS** |
| Swap | `0 B` total (`0 B` used — swapless host; preserving OS disk headroom is critical) | Noted |
| Root Filesystem (`/`) | `/dev/nvme0n1p6`, `ext4`, `rw,relatime,errors=remount-ro`, `107,679,080,448` B (`100.28 GiB` / `101G` df), `46,687,588,352` B used (`43.48 GiB`), **`55,474,409,472` B available (`51.66 GiB` / `52G` df, `46%` used)** | **FAIL (Storage Gate)** |
| EFI System Partition (`/boot/efi`) | `/dev/nvme0n1p1`, `vfat`, `256M` total, `152M` available (`41%` used) | Preserved untouched |
| Current User & Groups | `uid=1000(vaed)` — in `sudo`; **NOT** in `kvm` or `libvirt` (neither libvirt package nor `libvirt` group provisioned yet) | Requires `usermod -aG libvirt,kvm "$USER"` after install |
| Non-interactive `sudo` | `sudo -n true` fails (`SUDO_NONINTERACTIVE=no`) | Requires owner's interactive terminal |

---

## 3. External Storage Availability

`lsblk -e7 -o NAME,PATH,SIZE,MODEL,TRAN,TYPE,FSTYPE,LABEL,UUID,MOUNTPOINTS` detected **only one block device** — the internal `476.9G` NVMe SSD (`/dev/nvme0n1`):

| Partition | Size | Filesystem | Label | Mountpoint | Policy |
|---|---:|---|---|---|---|
| `/dev/nvme0n1p1` | `260M` | `vfat` | `SYSTEM_DRV` | `/boot/efi` | Protected host EFI boot partition — untouched |
| `/dev/nvme0n1p2` | `16M` | — | (MSR) | — | Protected Windows MSR — untouched |
| `/dev/nvme0n1p3` | `177G` | `ntfs` | `Windows-SSD` | (unmounted) | Protected host dual-boot OS — **DO NOT MOUNT / RESIZE / USE** |
| `/dev/nvme0n1p4` | `195.3G` | `ntfs` | `New Volume` | (unmounted) | Protected host NTFS volume — **DO NOT MOUNT / RESIZE / USE** |
| `/dev/nvme0n1p5` | `2G` | `ntfs` | `WINRE_DRV` | (unmounted) | Protected Windows Recovery — **DO NOT MOUNT / RESIZE / USE** |
| `/dev/nvme0n1p6` | `102.5G` | `ext4` | — | `/` | Host Kali Linux root (`51.66 GiB` free — below `83.3 GiB` min) |

- **External USB/NVMe storage connected:** **None (`0` external devices detected).**
- **Dedicated mount point `/mnt/veyonix-vms`:** **Does not exist** (`/mnt` is an empty `root:root` directory).
- **Storage Capacity Gate Verdict:** **BLOCKED.**
  - Minimum required for simultaneous Windows 10 + Windows 11 thin `qcow2` VMs + 2 ISOs + tooling + artifacts + `15 GiB` mandatory swapless Kali OS headroom: **`~83.3 GiB`** (`~31.6 GiB` shortfall on `/`).
  - Recommended dedicated external volume: **`>= 256 GB` external USB 3.x NVMe/SSD** formatted `ext4`, providing **`>= 120 GiB` genuinely available** at `/mnt/veyonix-vms`. (Do not rely on an advertised `128 GB` USB flash drive; usable formatted capacity and random I/O throughput are insufficient for two Windows VMs with snapshots.)
  - Compliant with Section 2: No VMs created, no large ISO files downloaded to `/`, no internal partitions touched, no files deleted, no devices formatted.

---

## 4. Package Installation Results (Simulation & Risk Audit)

None of the ten KVM/libvirt packages or `gh` are currently installed (`command -v` confirmed absent for `qemu-system-x86_64`, `qemu-img`, `virsh`, `virt-install`, `virt-manager`, `virt-viewer`, `swtpm`, `gh`; `/usr/share/OVMF` does not exist).

### 4.1 Verified Kali Rolling APT Candidates

APT cache last updated on host: `2026-12-24 12:31:12 +0530` (`http.kali.org_kali_dists_kali-rolling_InRelease`). Because `sudo apt-get update` requires interactive root authentication, read-only simulations were run with `-s -o Debug::NoLocking=1` against the current APT cache:

| Target Package | Installed | Verified Kali Rolling Candidate |
|---|---|---|
| `qemu-system-x86` | `(none)` | `1:11.1.4+ds-1` |
| `qemu-utils` | `(none)` | `1:11.1.4+ds-1` |
| `libvirt-daemon-system` | `(none)` | `12.10.0-2` |
| `libvirt-clients` | `(none)` | `12.10.0-2` |
| `virtinst` | `(none)` | `1:5.1.0-2` |
| `virt-manager` | `(none)` | `1:5.1.0-2` |
| `virt-viewer` | `(none)` | `11.0-4` |
| `swtpm` | `(none)` | `0.10.2-2` |
| `swtpm-tools` | `(none)` | `0.10.2-2` |
| `ovmf` | `(none)` | `2026.11+ds-1` |

### 4.2 Simulation Summary & Risk Finding (Section 3 Mandatory Stop)

| Simulation Mode | Newly Installed | Upgraded | Removed | Held/Not Upgraded |
|---|---:|---:|---:|---:|
| Default (`apt-get -s install ...`) | `110` | **`13`** | `0` | `1473` |
| Minimal (`apt-get -s --no-install-recommends install ...`) | `72` | **`13`** | `0` | `1473` |

**CRITICAL RISK FINDING — Unexpected Core-OS `systemd`/`udev` Upgrade:**
Even under `--no-install-recommends`, installing `libvirt-daemon-system` triggers **13 package upgrades**, of which **10 are core PID 1 `systemd` / `udev` / `libpam-systemd` packages** and **3 are `libxml2` packages**:

1. `libsystemd0`: `261.2-1` -> `262.2-1`
2. `libnss-systemd`: `261.2-1` -> `262.2-1`
3. `systemd-userdbd`: `261.2-1` -> `262.2-1`
4. `systemd-sysv`: `261.2-1` -> `262.2-1`
5. `libpam-systemd`: `261.2-1` -> `262.2-1`
6. `libsystemd-shared`: `261.2-1` -> `262.2-1`
7. `systemd`: `261.2-1` -> `262.2-1`
8. `systemd-timesyncd`: `261.2-1` -> `262.2-1`
9. `udev`: `261.2-1` -> `262.2-1`
10. `libudev1`: `261.2-1` -> `262.2-1`
11. `libxml2-16`: `2.15.3+dfsg-1+b1` -> `2.15.4+dfsg-1+b1`
12. `libxml2-dev`: `2.15.3+dfsg-1+b1` -> `2.15.4+dfsg-1+b1`
13. `libxml2-utils`: `2.15.3+dfsg-1+b1` -> `2.15.4+dfsg-1+b1`

- **Root Cause (Verified via `apt-cache depends`):** `libvirt-daemon-driver-qemu (12.10.0-2)` declares a hard `Depends: systemd-container | sysvinit-core`. Installing `systemd-container (262.2-1)` forces exact-version upgrades of `systemd` and all coupled `systemd`/`udev` binaries (`261.2-1` -> `262.2-1`) because Kali Rolling is currently `1473` packages ahead of the host's installed baseline.
- **Zero Package Removals:** `0` packages removed in either simulation.
- **Safety Gate Decision:** Compliant with Section 3 ("Identify unexpected removals, upgrades, or unrelated package changes. Stop and report any risky changes") and interactive-terminal-only `sudo` policy, **no packages were installed**. Upgrading live PID 1 `systemd` + `udev` + `libpam-systemd` on Kali Rolling requires explicit owner awareness and an interactive terminal (plus a planned reboot afterward so PID 1 and `libsystemd` match cleanly). Re-run `sudo apt-get update` and re-simulate immediately before installing to confirm `0 to remove` still holds against live Kali mirrors.
- **Note on `--no-install-recommends`:** Using default recommends (`110` new packages) includes helpful QEMU/libvirt extras (`passt`, `qemu-block-extra`, `qemu-system-gui`, `qemu-system-modules-spice`, `open-iscsi`, `lvm2`), whereas `--no-install-recommends` reduces new packages from `110` to `72` (omitting `open-iscsi`/`lvm2`/`passt` while keeping `qemu-system-x86`, `libvirt-daemon-system`, `swtpm`, `ovmf`, `virt-manager`, `virt-viewer`). Neither avoids the `systemd` upgrade.

---

## 5. KVM/libvirt Configuration

- **Current State:** **NOT INSTALLED / NOT CONFIGURED.**
- **Kernel Readiness:** Ready (`AMD-V` enabled, `/dev/kvm` present, `kvm` and `kvm_amd` loaded).
- **Pending Post-Install Verification Gates (Section 3):**
  - `libvirtd` systemd service active and enabled.
  - Local Unix socket only (verify `libvirtd-tcp.socket` and `libvirtd-tls.socket` remain disabled/inactive; never expose libvirt sockets to the network).
  - `vaed` added to `libvirt` and `kvm` groups.
  - `virsh --connect qemu:///system net-list --all` confirms `default` NAT network active and autostart enabled.
  - `swtpm --version` and `swtpm_setup --help` verify TPM 2.0 emulator readiness.
  - `/usr/share/OVMF/OVMF_CODE_4M.ms.fd` (or `OVMF_CODE_4M.secboot.fd`) and `OVMF_VARS_4M.ms.fd` present for UEFI + Secure Boot Windows 11 qualification.
  - Dedicated libvirt storage pool pointed at `/mnt/veyonix-vms/disks` (only after external SSD is mounted).

---

## 6. GitHub CLI Version & Verified Official Provenance

- **Installed Version:** **`NOT INSTALLED`** (`command -v gh` returned absent; `~/.config/gh` does not exist).
- **Distribution Source Verified (Section 4):** Official GitHub CLI signed APT repository (`https://cli.github.com/packages`, suite `stable`, component `main`). Verified read-only in an ephemeral temp directory (automatically cleaned up) with zero host modifications:
  - **Official Keyring URL:** `https://cli.github.com/packages/githubcli-archive-keyring.gpg`
  - **Keyring File SHA-256:** `6084d5d7bd8e288441e0e94fc6275570895da18e6751f70f057485dc2d1a811b`
  - **Active RSA-4096 Signing Key (Valid):**
    - Fingerprint: **`7F38 BBB5 9D06 4DBC B3D8 4D72 5612 B364 6231 3325`**
    - Key ID: `5612B36462313325` (`created 2026-04-07 [SC]`, UID `GitHub CLI <opensource+cli@github.com>`)
    - Encryption Subkey: `F4CAB2C46C97E579` (`B84252FAAA164D9EBEA2E2C1F4CAB2C46C97E579`)
  - **Legacy Key in Bundle (Expired):** `2C61 0620 1985 B60E 6C7A C873 23F3 D4EA 7571 6059` (`created 2022-09-06`, expired `2026-09-05`)
  - **Cryptographic `InRelease` Verification (`gpgv`):**
    ```text
    gpgv: Signature made Thursday 17 December 2026 03:14:45 AM IST
    gpgv:                using RSA key 7F38BBB59D064DBCB3D84D725612B36462313325
    gpgv: Good signature from "GitHub CLI <opensource+cli@github.com>"
    ```
  - **Verified Latest Signed `amd64` Package (`dists/stable/main/binary-amd64/Packages`):**
    - Package / Version: **`gh` `2.108.0`** (`amd64`, MIT)
    - Filename: `pool/main/g/gh/gh_2.108.0_amd64.deb`
    - Size: `15,327,042` bytes (`14.62 MiB`); `Installed-Size: 41,189 KiB` (`40.22 MiB`)
    - Package SHA-256: `76a64c047e63e296c7dc193ec56918dd852b6da8f1dbeeab5e60eb1faed01b7f`
    - Dependencies: **`Depends: git`** (already installed — **zero unrelated system or `systemd` upgrades**!).

---

## 7. Authenticated GitHub Account

- **Status:** **`NOT AUTHENTICATED (BLOCKED — INTERACTIVE LOGIN REQUIRED)`**
- **Required Account:** `RevolveVaed`
- **Reason:** `gh` is not installed, `~/.config/gh` does not exist, and `gh auth login -h github.com -p https -w` requires the owner to authenticate interactively in their browser/terminal.
- **Security Compliance:** Zero passwords, personal access tokens, one-time codes, or SSH private keys were requested or captured. Existing SSH keys and `github-revolvevaed` SSH host configuration were **not modified**.

---

## 8. Artifact ID and Provenance (CI Run #4)

Exact authoritative provenance established from hosted GitHub Actions CI Run #4 (pending authenticated download & local verification):

| Field | Authoritative Value |
|---|---|
| Repository | `RevolveVaed/Veyonix` |
| Branch | `feat/hardening-and-roadmap` |
| Source Commit (SHA-256) | `c131a7bd4884e6a818a3abf4648dc1ac40ffce867c9a7a459c80c9fd3ff45930` |
| Workflow Run | **Run #4** — ID **`52232954950`** (`9/9` jobs passed in `8m 07s`) |
| Workflow Run URL | https://github.com/RevolveVaed/Veyonix/actions/runs/52232954950 |
| Artifact ID | **`18024713851`** |
| Artifact Name | **`veyonix-agent-windows-x64-unsigned-msi`** |
| Expected ZIP Size | **`3,057,117` bytes** (`~2.92 MiB`) |
| Retention Expiry | **`2027-01-04T05:45:05Z`** *(7 days remaining from 2026-12-28 — recover promptly!)* |
| Local Download Status | **PENDING** (awaiting owner's `gh` install + `RevolveVaed` login; safe to stage in `~/veyonix-artifacts/run-4/` before external SSD is attached, then copy to `/mnt/veyonix-vms/artifacts/run-4/`) |

---

## 9. Archive SHA-256

- **Expected GitHub Actions ZIP Archive SHA-256 (Authoritative from CI Run #4):**
  ```text
  e39378ff7ceb1064e914040fdf44901943c34ab9dd4077354c09fc63108e5328
  ```
- **Local Downloaded Archive SHA-256:** **`NOT YET VERIFIED LOCALLY`** (artifact not yet downloaded due to unauthenticated GitHub CLI state).
- **Preservation Note:** `gh run download` extracts and removes the outer ZIP automatically. Section 14 Step B preserves the exact raw `3,057,117`-byte ZIP archive first via `gh api /repos/RevolveVaed/Veyonix/actions/artifacts/18024713851/zip` so its exact SHA-256 (`e39378ff...`) can be cryptographically verified before extracting and verifying the inner files (`*.msi`, `BUILD-METADATA.json`, `unsigned-manifest-0.1.0.json`, `build-summary-0.1.0.json`).

---

## 10. Extracted MSI SHA-256

- **Extracted MSI SHA-256:** **`PENDING DOWNLOAD AND EXTRACTION`** (must be computed separately on the extracted `.msi` file after Step B completes — **never** equated with the outer ZIP archive hash `e39378ff...`).
- **Required Companion Files to Inspect Post-Extraction (Section 7):**
  - Extracted `.msi` (compute independent `sha256sum`; do not modify, repackage, or execute on Linux)
  - `BUILD-METADATA.json` (verify commit `c131a7bd...` and Run #4 `52232954950`)
  - `unsigned-manifest-0.1.0.json`
  - `build-summary-0.1.0.json`

---

## 11. Signing Classification

- **Authoritative Classification:** **`UNSIGNED_TEST_ARTIFACT`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**
- No Authenticode code-signing certificate is applied to Artifact `18024713851`. It must never be labelled production-signed.

---

## 12. Windows ISO Availability and Official Provenance

Official Microsoft URLs and current lifecycle status were independently verified on `2026-12-28`:

| Media / Reference | Official Microsoft URL | Live Check (`2026-12-28`) | Provenance & Acquisition Requirement |
|---|---|---|---|
| **Windows 11 Enterprise Evaluation (x64)** | https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise | HTTP `403` to automated `curl` (Akamai browser/bot gate); confirmed active 90-day x64 Enterprise evaluation ISO via Microsoft Evaluation Center | **Interactive desktop browser registration required.** User must register and download the 64-bit English (US) ISO personally directly into `/mnt/veyonix-vms/isos/` *after* dedicated storage is mounted. |
| **Windows 10 Download Portal (Consumer / Media)** | https://www.microsoft.com/en-in/software-download/windows10ISO | HTTP `403` to automated `curl` (interactive browser required) | Consumer/public ISO download page (Home/Pro 22H2); does **not** supply licensed Windows 10 Enterprise / LTSC evaluation media. |
| **Windows 10 Enterprise IT Pro FAQ** | https://learn.microsoft.com/en-us/windows/deployment/planning/windows-10-enterprise-faq-itpro | HTTP `200` -> redirects to `https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/deployment/planning/windows-10-enterprise-faq-itpro` | Moved to Microsoft `previous-versions` archive following Windows 10 mainstream EoS. |
| **Windows 10 Enterprise / Education Lifecycle** | https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-and-education | HTTP `200` (Direct) | **Windows 10 `22H2` reached End of Support on October 14, 2025.** Any Windows 10 `22H2` qualification is strictly **legacy compatibility testing** unless scoped to a supported LTSC release. |
| **Windows 10 Enterprise LTSC 2021 Lifecycle** | https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2021 | HTTP `200` (Direct) | **Windows 10 Enterprise LTSC 2021** mainstream support ends **January 12, 2027** (5-year Fixed Lifecycle; ESU through Jan 8, 2030; **IoT Enterprise LTSC 2021** supported to Jan 13, 2032). Public Evaluation Center rotates out legacy Windows 10 evals; obtaining permanent Windows 10 Enterprise / LTSC 2021 ISO media requires an authenticated **Microsoft 365 Admin Center** (Volume Licensing) or **Visual Studio Subscriptions** portal account owned by the user. |

- **Strict Compliance (Section 8):** Zero multi-gigabyte ISO files were downloaded to `/`. Zero unofficial mirrors, modified ISOs, third-party activation scripts, or unauthorized product keys were used or recommended.

---

## 13. Remaining Blockers

| # | Blocker | Severity | Category | Unblock Owner |
|---|---|---|---|---|
| **B1** | **Insufficient Disk Capacity on `/` (`51.66 GiB` free vs. `83.3 GiB` min / `>= 120 GiB` rec) & No External Volume Mounted at `/mnt/veyonix-vms`** | **P0 — Hard Gate** | Hardware / Storage | User: attach dedicated `>= 256 GB` USB 3.x external SSD formatted `ext4` and mount at `/mnt/veyonix-vms` |
| **B2** | **KVM/libvirt Not Installed + Core `systemd`/`udev` Upgrade Advisory (`261.2-1 -> 262.2-1`, 10 packages + 3 `libxml2`)** | **P0 — Safety & Auth Gate** | OS / Hypervisor | User: run interactive `sudo apt-get update` + simulation check in local terminal, confirm `0 to remove` & accept `systemd` upgrade (reboot recommended afterward) |
| **B3** | **GitHub CLI (`gh`) Not Installed & Not Authenticated as `RevolveVaed`** | **P0 — Artifact Gate (Urgent before `2027-01-04T05:45:05Z`)** | Authentication | User: run interactive `sudo` official `gh` APT install (zero unrelated upgrades) + `gh auth login -h github.com -p https -w` |
| **B4** | **Run #4 Windows MSI Artifact (`18024713851`) Not Yet Downloaded / Inner MSI SHA-256 Unverified** | **P1 — Downstream of B3** | Artifact Integrity | User: execute Step B below immediately after B3 (stages `~3 MB` safely under `~/veyonix-artifacts/run-4/` before expiry) |
| **B5** | **Legitimate Windows 10 & Windows 11 x64 ISOs Not Yet Obtained** | **P1 — Downstream of B1** | Installation Media | User: download official ISOs via desktop browser directly to `/mnt/veyonix-vms/isos/` *after* B1 is mounted |

---

## 14. Exact Manual Steps the User Must Perform

Execute these steps in your own local interactive Kali Linux terminal (never paste passwords, tokens, or OTP codes into chat).

> **Priority recommendation:** Execute **Step A + Step B immediately** (requires `< 50 MiB` on `/`, zero `systemd` upgrades, and preserves Run #4 Artifact `18024713851` before its `2027-01-04T05:45:05Z` expiration). Then execute **Step C** (dedicated external SSD) and **Step D** (KVM/libvirt install + planned reboot), followed by **Step E** (official Windows ISOs).

### Step A — Install Official GitHub CLI (`gh`) & Authenticate as `RevolveVaed` (Safe Now, Zero Unrelated Upgrades)

```bash
# 1. Fetch official GitHub CLI signing key and verify its SHA-256 and GPG fingerprint BEFORE trusting it
TMP_KEY="$(mktemp)"
curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg -o "$TMP_KEY"
echo "6084d5d7bd8e288441e0e94fc6275570895da18e6751f70f057485dc2d1a811b  $TMP_KEY" | sha256sum -c -
gpg --show-keys --with-fingerprint "$TMP_KEY" | grep -F "7F38 BBB5 9D06 4DBC B3D8  4D72 5612 B364 6231 3325"

# 2. Install signed APT keyring and official GitHub CLI repository
sudo mkdir -p -m 755 /etc/apt/keyrings
sudo install -m 644 "$TMP_KEY" /etc/apt/keyrings/githubcli-archive-keyring.gpg
rm -f "$TMP_KEY"
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
  | sudo tee /etc/apt/sources.list.d/github-cli.list >/dev/null

# 3. Refresh ONLY the GitHub CLI repo metadata and simulate install (confirm ONLY gh installs, 0 unrelated upgrades)
sudo apt-get update -o Dir::Etc::sourcelist="sources.list.d/github-cli.list" -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0"
apt-get -s install gh
sudo apt-get install gh
gh --version

# 4. Authenticate interactively via browser as RevolveVaed (does NOT modify ~/.ssh or github-revolvevaed)
gh auth login -h github.com -p https -w

# 5. Verify exact required identity (MUST output RevolveVaed)
gh auth status
gh api user --jq .login
```

### Step B — Download & Cryptographically Verify CI Run #4 Windows MSI Artifact (Safe Now in `$HOME`)

*(Run while artifact `18024713851` is active — expires `2027-01-04T05:45:05Z`. Once `/mnt/veyonix-vms` is mounted in Step C, copy the verified directory to `/mnt/veyonix-vms/artifacts/run-4/`.)*

```bash
# Confirm authenticated login is RevolveVaed first
test "$(gh api user --jq .login)" = "RevolveVaed" || { echo "ERROR: Wrong GitHub account"; exit 1; }

ART_DIR="$HOME/veyonix-artifacts/run-4"
mkdir -p "$ART_DIR/extracted" "$ART_DIR/gh-run-download"

# 1. Download the EXACT original ZIP archive via authenticated GitHub API (preserves raw ZIP for SHA-256 verification)
gh api \
  -H "Accept: application/vnd.github+json" \
  /repos/RevolveVaed/Veyonix/actions/artifacts/18024713851/zip \
  > "$ART_DIR/veyonix-agent-windows-x64-unsigned-msi.zip"

# 2. Verify exact byte size (3,057,117) and exact authoritative ZIP SHA-256
stat -c '%s %n' "$ART_DIR/veyonix-agent-windows-x64-unsigned-msi.zip"
echo "e39378ff7ceb1064e914040fdf44901943c34ab9dd4077354c09fc63108e5328  $ART_DIR/veyonix-agent-windows-x64-unsigned-msi.zip" | sha256sum -c -
unzip -t "$ART_DIR/veyonix-agent-windows-x64-unsigned-msi.zip"

# 3. Extract without modifying the MSI and compute INDEPENDENT SHA-256 of the extracted MSI & metadata
unzip -o "$ART_DIR/veyonix-agent-windows-x64-unsigned-msi.zip" -d "$ART_DIR/extracted"
ls -la "$ART_DIR/extracted"
sha256sum "$ART_DIR/extracted/"*.msi > "$ART_DIR/extracted-msi.sha256"
cat "$ART_DIR/extracted-msi.sha256"

# 4. Inspect provenance metadata (verify Run #4 52232954950, commit c131a7bd..., UNSIGNED_TEST_ARTIFACT)
cat "$ART_DIR/extracted/BUILD-METADATA.json"
cat "$ART_DIR/extracted/unsigned-manifest-0.1.0.json"
cat "$ART_DIR/extracted/build-summary-0.1.0.json"

# Optional cross-check with preferred gh run download command (extracts directly)
gh run download 52232954950 -R RevolveVaed/Veyonix -n veyonix-agent-windows-x64-unsigned-msi -D "$ART_DIR/gh-run-download"
```

### Step C — Attach & Mount Dedicated External `ext4` Storage Volume (`/mnt/veyonix-vms`)

1. Attach a dedicated **`>= 256 GB` USB 3.x external NVMe/SSD** whose contents you explicitly own and have confirmed safe (never touch `/dev/nvme0n1p3`, `p4`, or `p5`).
2. Identify the new external partition with `lsblk -e7 -o NAME,PATH,SIZE,MODEL,TRAN,TYPE,FSTYPE,LABEL,UUID,MOUNTPOINTS`.
3. Once formatted `ext4` (only by you personally on the explicitly verified external device) and mounted at `/mnt/veyonix-vms`:
   ```bash
   sudo mkdir -p /mnt/veyonix-vms
   # Mount your verified external ext4 partition by UUID, e.g.:
   # sudo mount UUID="<YOUR-EXTERNAL-EXT4-UUID>" /mnt/veyonix-vms
   sudo chown -R "$USER:$USER" /mnt/veyonix-vms
   mkdir -p /mnt/veyonix-vms/{disks,isos,artifacts/run-4}
   df -hT /mnt/veyonix-vms   # Confirm ext4 and >= 120 GiB Avail
   cp -a "$HOME/veyonix-artifacts/run-4/." /mnt/veyonix-vms/artifacts/run-4/
   ```

### Step D — Install & Verify KVM/libvirt Stack (Review `systemd` Upgrade Before Confirming)

> **Advisory before running:** As documented in Section 4.2, installing `libvirt-daemon-system` on this Kali Rolling host upgrades 10 core `systemd`/`udev` packages (`261.2-1 -> 262.2-1`) and 3 `libxml2` packages (`0` removals). Run the simulation after `apt-get update` first, verify `0 to remove`, and plan a normal system reboot afterward.

```bash
# 1. Refresh Kali package index and re-verify exact upgrade/removal set BEFORE installing
sudo apt-get update
apt-get -s install \
  qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients \
  virtinst virt-manager virt-viewer swtpm swtpm-tools ovmf \
  | grep -E '(upgraded|newly installed|to remove|^Remv |^Inst .* \[)'

# 2. Only if 0 removals and you approve the systemd/libxml2 upgrades:
sudo apt-get install \
  qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients \
  virtinst virt-manager virt-viewer swtpm swtpm-tools ovmf

# 3. Grant user access to local libvirt/kvm, enable local daemon (NO network sockets!)
sudo usermod -aG libvirt,kvm "$USER"
sudo systemctl enable --now libvirtd
sudo systemctl disable --now libvirtd-tcp.socket libvirtd-tls.socket 2>/dev/null || true

# 4. Log out & back in (or reboot cleanly after the systemd upgrade), then verify:
lsmod | grep -E 'kvm(_amd)?'
systemctl status libvirtd --no-pager
virsh --connect qemu:///system version
virsh --connect qemu:///system net-list --all
# If default NAT network is inactive:
# virsh --connect qemu:///system net-start default && virsh --connect qemu:///system net-autostart default
swtpm --version
ls -la /usr/share/OVMF/
```

### Step E — Obtain Official Windows Installation Media (Only After Step C Storage Passes)

1. **Windows 11 Enterprise Evaluation (x64, 90-day):** Open https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise in your desktop browser, complete Microsoft's evaluation registration personally, and save the official x64 ISO to `/mnt/veyonix-vms/isos/`.
2. **Windows 10 (x64):** Decide whether qualification targets legacy **Windows 10 `22H2`** (reached EoS Oct 14, 2025; consumer media at https://www.microsoft.com/en-in/software-download/windows10ISO) or **Windows 10 Enterprise LTSC 2021** (supported until Jan 12, 2027; official ISO obtained via your Microsoft 365 Admin Center or Visual Studio Subscriptions portal). Save the legitimate ISO to `/mnt/veyonix-vms/isos/` and record its `sha256sum`.
3. Once Steps A–E are complete, resume Veyonix to verify the downloaded artifact hashes, configure the isolated NAT/UEFI/TPM 2.0 libvirt pool on `/mnt/veyonix-vms`, and execute native Windows 10/11 qualification (`VEYONIX-T0M.7`).
