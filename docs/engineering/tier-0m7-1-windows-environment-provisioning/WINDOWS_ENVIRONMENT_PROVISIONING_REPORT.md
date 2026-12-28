# VEYONIX-T0M.7.1 — Windows Qualification Environment Provisioning & MSI Acquisition Report

- **Mission ID:** `VEYONIX-T0M.7.1`
- **Date:** `2026-12-28`
- **Repository:** `RevolveVaed/Veyonix` (`https://github.com/RevolveVaed/Veyonix`, Git object format `sha256`)
- **Branch:** `feat/hardening-and-roadmap`
- **HEAD (Preserved Unchanged):** `c131a7bd4884e6a818a3abf4648dc1ac40ffce867c9a7a459c80c9fd3ff45930`
- **Destination `main` (Preserved Unchanged):** `06ff464f1095e3990e03c9c26a55b07c4971097c50181bceff7c9de07e635e81`
- **Original SHA-1 Repository (`/home/vaed/Desktop/Veyonix/Veyonix-`):** Untouched
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## Final Verdict

**`ENVIRONMENT PROVISIONING BLOCKED — STORAGE OR HYPERVISOR`**

*(Secondary concurrent blocker: **`ARTIFACT ACQUISITION BLOCKED — GITHUB AUTHENTICATION`** — `gh` CLI is not installed and the browser session on `https://github.com` is signed out.)*

---

## 1. Host Resource Inventory (Re-Verified 2026-12-28)

| Resource | Measured Value | Gate Assessment |
|---|---|---|
| Host OS & Kernel | Kali GNU/Linux Rolling `2026.3`, `Linux 7.2.15+kali-amd64 x86_64`, UEFI boot | Compatible |
| CPU & Virtualization | AMD Ryzen 7 7435HS (`16` threads, `AMD-V`) | **PASS** |
| KVM Kernel Support | `/dev/kvm` present (`root:kvm`); `kvm` and `kvm_amd` modules loaded | **PASS** |
| Memory | `31 GiB` total (`20 GiB` available, `0 B` swap) | **PASS** (sufficient for `4 GiB` Win10 + `4 GiB` Win11) |
| Linux Root Disk (`/dev/nvme0n1p6`, `ext4`) | `102.5 GiB` total, `44 GiB` used, **`51.7 GiB` free** | **BLOCKED (Insufficient for dual Win10 + Win11 + ISOs + snapshots + OS headroom)** |
| Unmounted Dual-Boot Partitions (`nvme0n1`) | `nvme0n1p3` (`177G ntfs Windows-SSD`), `nvme0n1p4` (`195.3G ntfs New Volume`), `nvme0n1p5` (`2G ntfs WINRE_DRV`) | **UNTOUCHED** (host dual-boot / personal partitions — never auto-mounted or resized) |
| Interactive `sudo` | `SUDO_NONINTERACTIVE=no` (`vaed` is in `sudo`, NOT in `kvm`/`libvirt`) | **BLOCKED** (requires owner's interactive sudo password) |
| Host Bootloader / Secure Boot | Untouched (`/boot/efi` UEFI intact; `mokutil` not installed) | Preserved |

---

## 2. Installed Hypervisor Versions & Verified Apt Candidates

No hypervisor is currently installed (`qemu-system-x86_64`, `virsh`, `VBoxManage`, `vmrun`, `vagrant`, `multipass` all absent). All required virtualization packages were verified in Kali Rolling repositories via `apt-cache policy` and `apt-get --dry-run`:

| Package | Installed | Verified Kali Rolling Candidate |
|---|---|---|
| `qemu-system-x86` | None | `1:11.1.4+ds-1` |
| `qemu-utils` | None | `1:11.1.4+ds-1` |
| `libvirt-daemon-system` | None | `12.10.0-2` |
| `libvirt-clients` | None | `12.10.0-2` |
| `virtinst` | None | `1:5.1.0-2` |
| `virt-manager` | None | `1:5.1.0-2` |
| `virt-viewer` | None | `11.0-4` |
| `swtpm` | None | `0.10.2-2` |
| `swtpm-tools` | None | `0.10.2-2` |
| `ovmf` | None | `2026.11+ds-1` |
| `gh` (GitHub CLI) | None | **Not in Kali default apt** — install from official GitHub apt repo (`https://cli.github.com/packages`) |

`apt-get --dry-run` confirmed clean dependency resolution (`110` newly installed, `13` upgraded, `0` removed).

---

## 3. Storage Capacity Calculation (Hard Blocker #1)

Using dynamically allocated thin `qcow2` disks (never preallocating full virtual size):

| Item | Realistic Disk Consumption |
|---|---:|
| KVM / QEMU / libvirt / virt-manager / swtpm / OVMF + `gh` packages | `~0.8 GiB` |
| Official Windows 10 Enterprise x64 ISO | `~5.5 GiB` |
| Official Windows 11 Enterprise x64 ISO | `~6.5 GiB` |
| `veyonix-qual-win10` thin `qcow2` (clean OS ~14 GiB + updates ~6 GiB + 4 snapshot deltas ~4 GiB) | `~24.0 GiB` |
| `veyonix-qual-win11` thin `qcow2` (clean OS ~18 GiB + updates ~7 GiB + 4 snapshot deltas ~5 GiB) | `~30.0 GiB` |
| Extracted MSI artifact, qualification logs, and staging | `~1.5 GiB` |
| Mandatory Kali Linux OS safety/recovery headroom (`/` on swapless host) | `15.0 GiB` |
| **Total Minimum Required (Simultaneous Win10 + Win11)** | **`~83.3 GiB` (Recommended: `100–120 GiB` free)** |
| **Currently Free on `/dev/nvme0n1p6` (`/`)** | **`51.7 GiB`** |
| **Net Shortfall on `/`** | **`~31.6 GiB` minimum (`~48–68 GiB` recommended)** |

**Decision (Section 3 Gate):** Stopped before creating VMs so host Kali Linux OS recovery headroom is never compromised and zero user files are deleted.

### Recommended Storage Unblock Options (Owner Decision Required)
1. **Recommended:** Attach a dedicated external USB 3.x NVMe/SSD formatted `ext4` (`>= 128 GiB`, e.g., mounted at `/mnt/veyonix-vms`) as the libvirt storage pool for both `qcow2` disks and ISOs.
2. **Sequential Single-VM Alternative (Zero Extra Hardware, Tight Margin):** If no external drive is attached, stage only ONE ISO + ONE VM at a time (~`31 GiB` peak + `~20 GiB` free headroom on `/`), qualify Windows 10 completely, export all redacted evidence, delete `veyonix-qual-win10` disk & ISO, and then provision Windows 11 — note this sacrifices simultaneous side-by-side Win10/Win11 retention.

---

## 4. Windows ISO Provenance & Interactive Acquisition Steps

- **Official Source ONLY:** Microsoft Evaluation Center — https://www.microsoft.com/en-us/evalcenter/
- **Windows 11 Enterprise Evaluation (64-bit, x64):** Available as a 90-day evaluation ISO (standard Enterprise or LTSC 2024 Evaluation) via Microsoft Evaluation Center; requires interactive browser registration/sign-in.
- **Windows 10 Enterprise Evaluation (64-bit, x64):** Standard Windows 10 reached mainstream end-of-support in October 2025; verify active Windows 10 Enterprise / LTSC 2021 Evaluation ISO availability directly on https://www.microsoft.com/en-us/evalcenter/ (or obtain legitimate x64 media via Microsoft 365 Admin Center / Visual Studio Subscriptions if Evaluation Center has rotated Windows 10 out).
- **VirtIO Guest Drivers (Optional, Official Signed Source Only):** Fedora/Red Hat official signed `virtio-win.iso` (or use standard SATA/AHCI + e1000e virtual devices for zero third-party drivers).
- **Prohibited:** Pirated ISOs, modified Windows builds, third-party activation scripts, unofficial mirrors, or unauthorized product keys.

---

## 5. Planned VM Specifications, Isolation & Snapshot Verification

Both VMs remain **`NOT PROVISIONED`** pending storage + interactive `sudo` + official ISOs. Exact reproducible `virt-install` commands once `/mnt/veyonix-vms` (`ext4`, `>= 120 GiB` free) and packages are ready:

### 5.1 Install KVM/libvirt & Official GitHub CLI (Operator Terminal)
```bash
# 1. Install KVM/QEMU/libvirt/UEFI/TPM 2.0 stack (no host bootloader or Secure Boot changes)
sudo apt-get update
sudo apt-get install -y \
  qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients \
  virtinst virt-manager virt-viewer swtpm swtpm-tools ovmf
sudo usermod -aG libvirt,kvm "$USER"
sudo systemctl enable --now libvirtd

# 2. Install official GitHub CLI (`gh`) from GitHub's signed apt repository
sudo mkdir -p -m 755 /etc/apt/keyrings
curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg | sudo tee /etc/apt/keyrings/githubcli-archive-keyring.gpg >/dev/null
sudo chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" | sudo tee /etc/apt/sources.list.d/github-cli.list >/dev/null
sudo apt-get update && sudo apt-get install -y gh
```
*(Log out and back in, or run `newgrp libvirt`, so group membership takes effect.)*

### 5.2 Create Isolated `veyonix-qual-win10` (x64, UEFI, NAT, No Host Shares)
```bash
VM_DIR=/mnt/veyonix-vms
mkdir -p "$VM_DIR/disks" "$VM_DIR/isos" "$VM_DIR/artifacts"
qemu-img create -f qcow2 "$VM_DIR/disks/veyonix-qual-win10.qcow2" 45G

virt-install \
  --name veyonix-qual-win10 \
  --osinfo win10 \
  --memory 4096 \
  --vcpus 4 \
  --machine q35 \
  --boot uefi \
  --disk path="$VM_DIR/disks/veyonix-qual-win10.qcow2",format=qcow2,bus=sata \
  --cdrom "$VM_DIR/isos/Win10_Enterprise_Eval_x64.iso" \
  --network network=default,model=e1000e \
  --graphics spice,listen=127.0.0.1 \
  --channel none \
  --noautoconsole
```

### 5.3 Create Isolated `veyonix-qual-win11` (x64, UEFI + Secure Boot + `swtpm` TPM 2.0, NAT)
```bash
qemu-img create -f qcow2 "$VM_DIR/disks/veyonix-qual-win11.qcow2" 50G

virt-install \
  --name veyonix-qual-win11 \
  --osinfo win11 \
  --memory 4096 \
  --vcpus 4 \
  --machine q35 \
  --boot uefi,loader.secure=yes \
  --tpm backend.type=emulator,backend.version=2.0,model=tpm-tis \
  --disk path="$VM_DIR/disks/veyonix-qual-win11.qcow2",format=qcow2,bus=sata \
  --cdrom "$VM_DIR/isos/Win11_Enterprise_Eval_x64.iso" \
  --network network=default,model=e1000e \
  --graphics spice,listen=127.0.0.1 \
  --channel none \
  --noautoconsole
```
- **Isolation guarantees:** NAT network (`default`), zero `virtiofs`/9p host mounts, zero shared `$HOME`/`.ssh`/credentials, `--channel none` disables SPICE clipboard/drag-and-drop sharing, separate `qcow2` disks.
- **Required 4-stage snapshots per VM** (after verifying UEFI/TPM2 via `Get-Tpm` and `Confirm-SecureBootUEFI` inside Win11):
  ```bash
  virsh snapshot-create-as <vm> 01-clean-os "Clean OS installation"
  virsh snapshot-create-as <vm> 02-os-updated "Windows updates completed; Defender/UAC verified"
  virsh snapshot-create-as <vm> 03-pre-veyonix "Before Veyonix MSI install (qualadmin + qualuser created)"
  virsh snapshot-create-as <vm> 04-pre-upgrade "Before Veyonix upgrade/LOCK_DEVICE testing"
  # Verify snapshot restore works:
  virsh snapshot-revert <vm> 03-pre-veyonix
  ```

---

## 6. CI Run #4 Artifact Provenance & Acquisition Instructions

Verified directly against public GitHub REST API (`https://api.github.com/repos/RevolveVaed/Veyonix/actions/artifacts/18024713851`):

| Field | Verified Value |
|---|---|
| Repository | `RevolveVaed/Veyonix` |
| Workflow Run | `52232954950` (Run #4 — all 9 jobs passed, commit `c131a7bd4884e6a818a3abf4648dc1ac40ffce867c9a7a459c80c9fd3ff45930`) |
| Artifact Name | `veyonix-agent-windows-x64-unsigned-msi` |
| Artifact ID | `18024713851` |
| Expected ZIP Size | `3,057,117` bytes |
| Expected ZIP Archive SHA-256 | `e39378ff7ceb1064e914040fdf44901943c34ab9dd4077354c09fc63108e5328` |
| Status / Expiration | `expired: false`, created `2026-12-28T05:45:05Z`, expires **`2027-01-04T05:45:05Z`** |
| Download Status | **`BLOCKED (AUTH_REQUIRED)`** — `gh` not installed and browser signed out |
| Extracted MSI SHA-256 | **PENDING DOWNLOAD** (never confuse with ZIP archive digest above!) |
| Signing Label | **`UNSIGNED_TEST_ARTIFACT` — NOT FOR PRODUCTION DEPLOYMENT** |

### Exact Operator Download & Verification Commands (Run After `gh auth login`)
```bash
# Authenticate interactively in your own terminal (never paste tokens into chat/logs)
gh auth login -h github.com -p https -w

QUAL_DIR=/tmp/veyonix-qual-run4-18024713851
mkdir -p "$QUAL_DIR/extracted"

# 1. Download raw ZIP archive via GitHub API to verify exact ZIP size & ZIP SHA-256
gh api repos/RevolveVaed/Veyonix/actions/artifacts/18024713851/zip > "$QUAL_DIR/veyonix-agent-windows-x64-unsigned-msi.zip"
stat -c '%s %n' "$QUAL_DIR/veyonix-agent-windows-x64-unsigned-msi.zip"   # Expect: 3057117
sha256sum "$QUAL_DIR/veyonix-agent-windows-x64-unsigned-msi.zip"        # Expect: e39378ff7ceb1064e914040fdf44901943c34ab9dd4077354c09fc63108e5328

# 2. Verify ZIP integrity & extract (DO NOT execute the MSI on Linux)
unzip -t "$QUAL_DIR/veyonix-agent-windows-x64-unsigned-msi.zip"
unzip -o "$QUAL_DIR/veyonix-agent-windows-x64-unsigned-msi.zip" -d "$QUAL_DIR/extracted"

# 3. Compute extracted MSI SHA-256 separately & compare against BUILD-METADATA.json / build-summary-0.1.0.json
sha256sum "$QUAL_DIR/extracted/veyonix-agent-0.1.0-x64.msi"
cat "$QUAL_DIR/extracted/BUILD-METADATA.json"
cat "$QUAL_DIR/extracted/build-summary-0.1.0.json"
cat "$QUAL_DIR/extracted/unsigned-manifest-0.1.0.json"
```

---

## 7. Qualification Harness Validation (`Invoke-VeyonixWindowsQualification.ps1`)

- **Path:** `docs/engineering/tier-0m7-native-windows-endpoint-qualification/scripts/Invoke-VeyonixWindowsQualification.ps1`
- **Host PowerShell AST Check (`pwsh 7.6.6`):** **PASS** (`1518` tokens, `0` parse errors).
- **Verified Parameters:** `MsiPath` (mandatory), `ExpectedMsiSha256` (mandatory), `VmIdentifier` (mandatory), `StartingCommitSha` (mandatory), `OutputDir` (default `C:\VeyonixQualification`), `BackendBaseUrl`, `BackendWsUrl`, `EnrollmentToken`, `RunUninstallAtEnd`.
- **Safety & Preflight Finding:**
  - All output logs and JSON records write exclusively under `$OutputDir` (`C:\VeyonixQualification`).
  - Does NOT weaken Defender, Firewall, UAC, or SmartScreen.
  - **Important Note for Section 11:** The current committed harness proceeds directly from MSI SHA-256 verification into `msiexec /i` (it does not yet have a `-PreflightOnly` switch). On each Windows guest, run this read-only preflight verification FIRST before executing the full harness:
    ```powershell
    # Read-only Windows guest preflight (before running Invoke-VeyonixWindowsQualification.ps1)
    Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture
    Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled
    (Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System).EnableLUA
    if (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) { Confirm-SecureBootUEFI }
    if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) { Get-Tpm | Select-Object TpmPresent, TpmReady }
    Get-FileHash -Path "C:\Temp\veyonix-agent-0.1.0-x64.msi" -Algorithm SHA256
    Get-AuthenticodeSignature -FilePath "C:\Temp\veyonix-agent-0.1.0-x64.msi" | Select-Object Status, StatusMessage
    ```

---

## 8. Remaining Blockers

1. **Storage Shortfall (`BLOCKED`):** Free `~32–68 GiB` additional space by attaching a dedicated `>= 128 GiB` `ext4` volume (or authorize single-VM sequential execution on `/`).
2. **Interactive `sudo` Required (`BLOCKED`):** Owner must run the `apt-get install` commands above for KVM/libvirt/swtpm/OVMF and official `gh` CLI.
3. **Interactive Microsoft Eval ISO Download (`BLOCKED`):** Owner must download official Windows 10 & Windows 11 x64 Evaluation ISOs from https://www.microsoft.com/en-us/evalcenter/.
4. **Interactive GitHub Authentication (`BLOCKED`):** Owner must authenticate `gh auth login` (or sign into GitHub in the browser) before `2027-01-04T05:45:05Z` to download Run #4 artifact `18024713851`.
