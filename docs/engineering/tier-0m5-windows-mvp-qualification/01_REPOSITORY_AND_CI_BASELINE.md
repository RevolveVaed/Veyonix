# Tier 0M.5 — 01: Repository Baseline, Host Capabilities & CI Review

**Mission ID:** `VEYONIX-T0M.5`  
**Date:** `2026-12-28`  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Environment & Version Numbers

| Component                                     | Observed Value / Version                                                                                                     |
| --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Operating System                              | `Linux Tonnegth 7.2.15+kali-amd64 x86_64`                                                                                    |
| Repository Path                               | `/home/vaed/Desktop/Veyonix/Veyonix-`                                                                                        |
| Active Branch                                 | `feat/hardening-and-roadmap`                                                                                                 |
| Starting Local `HEAD`                         | `6934d1bb1a36aadbb0fa313410882d11eb33c4a9`                                                                                   |
| Ending Local `HEAD`                           | `e8c90cad8361e109ef527db84b23e0c241ae88a7` _(1 authorized local F1 security commit)_                                         |
| Published `origin/feat/hardening-and-roadmap` | `204a9d12a41f1579bc50891b7233c17e3183bdc8` _(unchanged — zero pushes)_                                                       |
| Node.js / pnpm                                | `v22.24.0` / `9.15.9`                                                                                                        |
| Rust / Cargo                                  | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`                                              |
| Installed Rust Targets                        | `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-gnu`, `x86_64-pc-windows-msvc`                                                |
| PostgreSQL (Local)                            | `PostgreSQL 18.6 (Debian 18.6-3)` (`/usr/lib/postgresql/18/bin`; PG 17 absent)                                               |
| Redis (Local)                                 | `Redis 8.0.6` (`/usr/bin/redis-server`; Redis 7 absent)                                                                      |
| PowerShell                                    | `pwsh 7.6.6`                                                                                                                 |
| Browser                                       | `/usr/bin/chromium` (`Chrome/150.0.7871.181`)                                                                                |
| Docker / Podman / Nerdctl                     | **UNAVAILABLE** (`NOT_FOUND`; `systemctl is-active docker` = `inactive`)                                                     |
| Windows VM / Hypervisor Tooling               | **UNAVAILABLE** (`virsh`, `qemu-system-x86_64`, `VBoxManage`, `vmrun`, `wine`, `wix` = `NOT_FOUND`; zero existing VM images) |

---

## 2. Test Objective

1. Establish the exact Git baseline before executing any Tier 0M.5 work.
2. Verify complete preservation of Tier 0M.2, Tier 0M.3, Tier 0M.4, and all prior user-owned uncommitted documentation.
3. Discover actual local infrastructure capabilities (Windows VM, Docker, PostgreSQL, Redis, Chromium) without installing hypervisors, downloading OS ISOs, or modifying host system services.
4. Re-validate `.github/workflows/ci.yml` syntax, formatting, PowerShell AST, and job dependencies.

---

## 3. Exact Commands Executed

```bash
cd /home/vaed/Desktop/Veyonix/Veyonix-
git status --short
git status --branch
git branch --show-current
git rev-parse HEAD
git rev-parse origin/feat/hardening-and-roadmap
git log --oneline --decorate -15
git diff --check
git diff --cached --stat
git diff --stat

python3 -c 'import yaml; doc = yaml.safe_load(open(".github/workflows/ci.yml")); print(list(doc["jobs"].keys()))'
pnpm exec prettier --check .github/workflows/ci.yml
# Plus pwsh 7.6.6 Parser::ParseFile AST check on all 3 Windows pwsh CI steps
```

---

## 4. Expected Result

- Starting `HEAD` matches `6934d1bb1a36aadbb0fa313410882d11eb33c4a9` (`ahead 2` of `origin/feat/hardening-and-roadmap` at `204a9d12a41f1579bc50891b7233c17e3183bdc8`).
- Index empty (`0` staged files), `git diff --check` clean.
- Tier 0M.2 (`9` files), Tier 0M.3 (`8` files), and Tier 0M.4 (`8` uncommitted files) intact.
- `.github/workflows/ci.yml` passes YAML parse, Prettier check, and `pwsh 7.6.6` AST validation on all Windows steps.

---

## 5. Actual Result

- **Git baseline matched verbatim:** Starting `HEAD` = `6934d1bb1a36aadbb0fa313410882d11eb33c4a9`, `origin/feat/hardening-and-roadmap` = `204a9d12a41f1579bc50891b7233c17e3183bdc8`, `0` staged files, `git diff --check` exited `0`.
- **Preservation confirmed:** All `9` Tier 0M.2 deliverables, `8` Tier 0M.3 deliverables, `8` Tier 0M.4 deliverables, and prior uncommitted Tier 0H–0M.1 evidence remain untouched.
- **CI workflow audit confirmed:**
  - `YAML_VALID=true`
  - Triggers: `push` (`main`, `develop`, `feat/hardening-and-roadmap`), `pull_request` (`main`, `develop`), `workflow_dispatch`
  - Jobs (`7` definitions / `9` matrix instances): `lint`, `security-audit`, `unit-tests`, `integration-tests` (`PG 17+Redis 7`, `PG 18+Redis 8`), `build`, `rust-agent` (`ubuntu-latest`, `windows-latest`), `docker`
  - Shared workspace packages (`@veyonix/shared-types`, `@veyonix/shared-config`) build before `unit-tests` (`.github/workflows/ci.yml:113-116`) and before `integration-tests` (`.github/workflows/ci.yml:218-221`).
  - Backend builds before `test:e2e` inside `integration-tests` (`.github/workflows/ci.yml:238-241`).
  - Windows MSI COM inspection uses `SELECT \`Property\`, \`Value\` FROM \`Property\`` with in-PowerShell filtering and deterministic COM object cleanup (`.github/workflows/ci.yml:375-460`), remains fail-closed on missing properties/files/services, runs `veyonix-release-signer` roundtrip (`.github/workflows/ci.yml:486-516`), and uploads `veyonix-agent-windows-x64-unsigned-msi` (`.github/workflows/ci.yml:518-528`).
  - All 3 `pwsh` steps parsed with zero syntax errors (`PWSH_PARSE_OK step=6, step=7, step=8`).
  - `pnpm exec prettier --check .github/workflows/ci.yml` exited `0`.

---

## 6. Pass/Fail Status & Artifact Hashes

- **Baseline & CI Static Audit Status:** **PASS**
- **SHA-256 (`.github/workflows/ci.yml`):** `d52e4394ddb5997b82909e110973a6fd8f90b3f46e19331d2f67dec59e10799e`
- **SHA-256 (`apps/backend/dist/server.js`):** `56ead5717a55edac3f587df86704669a7ac1685d29f17b422b257dd1a1df7457`
- **SHA-256 (`apps/backend/dist/worker.js`):** `559fe8ce7f227cabe8d16120ff3d6aa84e443caa3de71a39cf2e01cd7ec444cc`
- **SHA-256 (`apps/frontend/dist/index.html`):** `1d2eef82c88341776f4aca7a7dd449025457ee265784bb466a03ad6accc14656`

---

## 7. Limitations

- This host is a Linux-only environment without Docker or a Windows virtual machine; therefore hosted GitHub Actions (`PG 17+Redis 7`, live Windows COM MSI inspection, Docker daemon) and native Windows 10/11 runtime qualification cannot be executed locally and remain explicitly marked `NOT RUN` or `BLOCKED` in subsequent reports.
