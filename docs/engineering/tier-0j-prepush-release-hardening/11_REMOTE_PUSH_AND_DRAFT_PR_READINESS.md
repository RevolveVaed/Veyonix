# 11 — Remote Push & Draft PR Activation Readiness (Workstream H)

**Mission ID:** `VEYONIX-T0J-PREPUSH-RELEASE-HARDENING`  
**Owner Authorization Status:** **`OWNER INTEGRATION & PUSH AUTHORIZATION REQUIRED — ZERO GIT MUTATIONS PERFORMED`**

---

## 1. Live Read-Only Remote Topology Re-Verification (`2026-12-25`)

Verified directly via `git remote -v` and read-only `git ls-remote --heads origin`:

- **Remote Name / URL:** `origin` → `https://github.com/Vaedshukla/Veyonix-.git` (no embedded credentials)
- **Local Branch / HEAD:** `feat/hardening-and-roadmap` @ `e91e83d29817c97ae0b0fdda84ad2ddc89578efb` (unchanged)
- **Remote Branches Currently on `origin`:**
  - `refs/heads/main` → `fa434793480eb170bbbea6a47cd06384fac55416`
  - `refs/heads/fix/registration-api-integration-4781129911573385746` → `3676209bae1847473f649c8f2da142dae22d1657`
- **Remote `feat/hardening-and-roadmap` Exists?** **`NO`** (safe new-branch push; zero overwrite risk; zero force-push needed)
- **Merge Base (`origin/main`, `HEAD`):** `fa434793480eb170bbbea6a47cd06384fac55416` (`18` committed commits ahead, `0` behind; `0` divergence)
- **Protected Refs Verified Untouched:** `main` (`43d011b`), `phase-2a/fastify-5-migration` (`1162723`), `origin/main` (`fa43479`).

---

## 2. Exact Owner-Controlled Integration & Remote CI Activation Sequence

> [!IMPORTANT]
> **DO NOT RUN AUTOMATICALLY.** Tier 0J's `14` engineering changes (`11` modified + `3` new) and Tier 0H/0I/0J documentation remain uncommitted in the working tree. Once the owner approves Tier 0J, execute this clean sequence:

```bash
cd /home/vaed/Desktop/Veyonix/Veyonix-

# ── Step 1 (Owner-Authorized Local Integration Commit for Tier 0J Code/CI/Infra) ──
# Verify baseline before staging
test "$(git branch --show-current)" = "feat/hardening-and-roadmap"
test "$(git rev-parse HEAD)" = "e91e83d29817c97ae0b0fdda84ad2ddc89578efb"
test "$(git diff --cached --name-only | wc -l)" -eq 0

# Stage ONLY the 14 Tier 0J engineering files (never git add -A)
git add -- \
  .github/workflows/ci.yml \
  docker-compose.yml \
  docker-compose.tools.yml \
  apps/backend/.env.example \
  apps/frontend/package.json \
  pnpm-lock.yaml \
  apps/agent/crates/crypto/src/identity.rs \
  apps/agent/crates/crypto/src/lib.rs \
  apps/agent/crates/veyonix-agent/Cargo.toml \
  apps/agent/crates/veyonix-agent/src/lib.rs \
  apps/agent/crates/veyonix-agent/src/main.rs \
  apps/agent/crates/veyonix-agent/src/updater.rs \
  apps/agent/crates/veyonix-agent/src/bin/veyonix-release-signer.rs \
  apps/agent/installer/windows/build-and-sign-msi.ps1
git diff --cached --stat
git diff --cached --check
git commit -m "ci(release): harden CI triggers, WiX MSI build, Compose migrations, and Ed25519 manifest signing"

# (Optional separate docs commit if desired for Tier 0H post-commit + Tier 0I + Tier 0J reports)

# ── Step 2 (Owner-Authorized Remote Push — Triggers CI Immediately via T0I-CI-001 Fix!) ──
test -z "$(git ls-remote --heads origin feat/hardening-and-roadmap)"
git push -u origin feat/hardening-and-roadmap

# ── Step 3 (Inspect All 7 CI Jobs / 9 Runs on GitHub Actions) ──
# Verify green runs for:
#   lint, security-audit, unit-tests,
#   integration-tests (PG 17 + Redis 7), integration-tests (PG 18 + Redis 8),
#   build (incl. frontend test:runtime),
#   rust-agent (ubuntu-latest), rust-agent (windows-latest + WiX 4.0.6 unsigned MSI + signer CLI),
#   docker (prod + migrator + live SIGTERM + Compose migration-failure gating)

# ── Step 4 (Open Draft Pull Request to main — DO NOT MERGE) ──
# https://github.com/Vaedshukla/Veyonix-/compare/main...feat/hardening-and-roadmap?expand=1
# Choose "Create draft pull request" to execute pull_request-scoped checks safely.
```

### Safe Rollback Procedure

- Close the Draft PR (no commit ever touches `origin/main`).
- Optionally remove the remote feature branch: `git push origin --delete feat/hardening-and-roadmap && git branch --unset-upstream feat/hardening-and-roadmap`.
