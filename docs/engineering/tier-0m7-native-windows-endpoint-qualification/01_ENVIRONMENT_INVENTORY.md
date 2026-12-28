# 01 — Environment Inventory & Windows 10/11 Provisioning Guide

## 1. Execution Host Audit (2026-12-28)

Verified directly on the Kali Linux engineering host:

| Field | Verified Value |
|---|---|
| Host OS | Kali GNU/Linux Rolling `2026.3` (`Linux 7.2.15+kali-amd64 x86_64`) |
| CPU | AMD Ryzen 7 7435HS (`16` logical CPUs, `AMD-V` hardware virtualization enabled) |
| KVM Device | `/dev/kvm` present (`crw-rw----+ root:kvm`) |
| RAM | `31 GiB` total (`21 GiB` available) |
| Disk (`/`) | `101 GiB` total, `44 GiB` used, **`52 GiB` available** (`nvme0n1p6`) |
| Installed Hypervisors | **None** (`qemu-system-x86_64`, `virsh`, `VBoxManage`, `vmrun`, `vagrant`, `multipass` all missing) |
| Container Runtimes | **None** (`docker`, `podman` missing) |
| Windows VM Images / ISOs on Disk | **None** (`0` `.qcow2`, `.vdi`, `.vmdk`, `.vhdx`, or Windows `.iso` files found under `/home/vaed`) |
| Available Helper Tools | `pwsh 7.6.6`, `xfreerdp`, `7z`, `unzip`, `python3` (`olefile`, `zipfile`), `rustc 1.100.1` (`linux-gnu`, `windows-gnu`, `windows-msvc`) |
| GitHub CLI (`gh`) | **Not installed**; built-in browser session on `github.com` is **signed out** (`BLOCKED / AUTH_REQUIRED` for artifact zip download) |

## 2. Target Test Environments Status

| Parameter | Windows 10 x64 VM | Windows 11 x64 VM |
|---|---|---|
| Status | **UNAVAILABLE (`BLOCKED`)** | **UNAVAILABLE (`BLOCKED`)** |
| Windows Edition | Not provisioned | Not provisioned |
| Version & Build | Not provisioned | Not provisioned |
| Architecture | Target: `x86_64` (`x64`) | Target: `x86_64` (`x64`) + vTPM 2.0 + Secure Boot UEFI |
| RAM / Storage | Target: `4 GiB` RAM / `40 GiB` thin disk | Target: `4 GiB` RAM / `45 GiB` thin disk |
| Snapshot Capability | Required before MSI install & before `LOCK_DEVICE` | Required before MSI install & before `LOCK_DEVICE` |
| Administrator Access | Required (disposable local admin + disposable standard user) | Required (disposable local admin + disposable standard user) |
| Clean Restore | Required | Required |

> **Hard Constraint Note:** Running both Windows 10 and Windows 11 VMs simultaneously on `/dev/nvme0n1p6` requires ~`70–90 GiB` free storage (including ISO staging and qcow2 snapshots), which exceeds the `52 GiB` currently free on `/`. Provisioning should either attach an external/secondary volume (`>= 120 GiB`) or qualify Windows 10 first, archive redacted evidence, remove the Win10 disk, and then provision Windows 11 (or use an isolated lab hypervisor host). No paid cloud VMs were provisioned without authorization, and no personal/production Windows machines were substituted.

## 3. Reproducible Zero-Cost Windows 10 & Windows 11 VM Provisioning Instructions

### 3.1 Install KVM/QEMU + Libvirt + TPM 2.0 Emulation (Linux Host)
```bash
sudo apt-get update
sudo apt-get install -y \
  qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients \
  virtinst ovmf swtpm swtpm-tools virt-viewer
sudo usermod -aG libvirt,kvm "$USER"
sudo systemctl enable --now libvirtd
```

### 3.2 Obtain Official Microsoft Evaluation ISOs (Zero Paid Licensing)
1. Download **Windows 10 Enterprise Evaluation (64-bit, English)** and **Windows 11 Enterprise Evaluation (64-bit, English)** from the Microsoft Evaluation Center (`https://www.microsoft.com/en-us/evalcenter/`) onto a volume with `>= 120 GiB` free space.
2. Verify ISO SHA-256 digests before mounting.

### 3.3 Create Isolated Disposable VMs with Clean Snapshots
- **Windows 10 x64 (`veyonix-qual-win10`):**
  - `4 vCPU`, `4096 MiB` RAM, `45 GiB` thin `qcow2`, UEFI (`OVMF`), isolated NAT/host-only network reachable to a disposable Veyonix test backend (`docker compose --profile app up -d` on host or isolated test subnet).
  - Create two local accounts: `qualadmin` (member of `Administrators`) and `qualuser` (standard `Users` account for DACL & DPAPI negative testing).
  - Keep Windows Defender, Windows Firewall, UAC, and SmartScreen at factory defaults (do NOT disable).
  - Take baseline snapshot:
    ```bash
    virsh snapshot-create-as veyonix-qual-win10 clean-baseline "Pre-MSI clean Windows 10 x64 snapshot"
    ```
- **Windows 11 x64 (`veyonix-qual-win11`):**
  - `4 vCPU`, `4096 MiB` RAM, `50 GiB` thin `qcow2`, UEFI + Secure Boot (`OVMF_CODE_4M.ms.fd`) + `swtpm` virtual TPM 2.0 (`--tpm backend.type=emulator,backend.version=2.0,model=tpm-tis`).
  - Create identical `qualadmin` and `qualuser` accounts with Defender/Firewall/UAC/SmartScreen untouched.
  - Take baseline snapshot:
    ```bash
    virsh snapshot-create-as veyonix-qual-win11 clean-baseline "Pre-MSI clean Windows 11 x64 snapshot"
    ```

### 3.4 Download CI MSI Artifact & Run Qualification Harness Inside Each VM
1. Authenticate GitHub CLI on the operator workstation (`gh auth login`) and download the CI artifact into a non-repo folder:
   ```bash
   mkdir -p /tmp/veyonix-qual-artifacts
   gh run download 52228589002 -R RevolveVaed/Veyonix \
     -n veyonix-agent-windows-x64-unsigned-msi \
     -D /tmp/veyonix-qual-artifacts
   ```
   *(Or download the newer Run #4 artifact once the Tier 0M.7 preflight remediation commit completes CI.)*
2. Verify extracted `veyonix-agent-0.1.0-x64.msi` SHA-256 against `BUILD-METADATA.json` and `build-summary-0.1.0.json`.
3. Copy the MSI and `scripts/Invoke-VeyonixWindowsQualification.ps1` into the disposable VM and run from an elevated PowerShell prompt:
   ```powershell
   .\Invoke-VeyonixWindowsQualification.ps1 `
     -MsiPath "C:\Temp\veyonix-agent-0.1.0-x64.msi" `
     -ExpectedMsiSha256 "<SHA256_FROM_BUILD_METADATA_JSON>" `
     -VmIdentifier "veyonix-qual-win10" `
     -StartingCommitSha "72248bda2ac8138cec052effd74bf5fe0b2fbf50f73c2fdda4c472cb8fb28941" `
     -BackendBaseUrl "http://<ISOLATED_TEST_BACKEND_IP>:3000" `
     -EnrollmentToken "<DISPOSABLE_ORG_ENROLLMENT_TOKEN>" `
     -RunUninstallAtEnd
   ```
4. Before testing `LOCK_DEVICE` (Section 10), take a dedicated `pre-lock-test` snapshot so console access can be restored immediately if needed.
