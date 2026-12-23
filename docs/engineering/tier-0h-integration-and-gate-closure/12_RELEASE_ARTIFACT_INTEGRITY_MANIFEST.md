# 12 — Release Artifact Integrity Manifest

**Mission ID:** `VEYONIX-T0H-INTEGRATION-AND-GATE-CLOSURE`  
**Repository:** `/home/vaed/Desktop/Veyonix/Veyonix-`  
**Branch:** `feat/hardening-and-roadmap`  
**Baseline HEAD:** `b7adc887ecc87611b4efaf32596fd13c556bfd57`  
**Manifest Timestamp (UTC):** `2026-12-23T07:30:00Z`  
**Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

> [!CAUTION]
> **RELEASE STATUS: `NOT FOR PRODUCTION DEPLOYMENT`**
>
> This manifest records cryptographic SHA-256 integrity digests of **local pre-integration source baselines, deterministic JavaScript builds, database migrations, and an unsigned Linux→Windows GNU debug cross-compiled binary** verified on this Linux workstation (`PostgreSQL 18.6`, `Redis 8.0.6`).
>
> **Production Docker images and Authenticode-signed Windows MSI installers have NOT been built or signed.** Deployment to staging or production is prohibited until the owner authorizes Git integration and all nine external qualification gates (`EXT-01..EXT-09`) pass on genuine target infrastructure.

---

## 1. Authoritative Local Build & Verification Baseline

All digests in this document were independently recomputed live from disk during Tier 0H (`2026-12-23`) and match Tier 0G byte-for-byte (zero source code, migration, dependency, or build mutations occurred in Tier 0H).

| Verification Dimension          | Verified Local Result (Inherited from Tier 0G, Zero Code Changes)                                                                                                                           | Scope / Limitation                                                       |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| **Automated Test Suite**        | **`307` passed, `0` failed, `1` ignored** (`85` backend unit, `23` backend integration, `78` backend E2E, `12` frontend runtime, `109` Rust + `1` Windows-only DPAPI ignored)               | Local Linux host (`PostgreSQL 18.6`, `Redis 8.0.6`)                      |
| **Database Migrations**         | **`12 / 12` additive Prisma migrations** (`20261210000000` through `20261223000000`)                                                                                                        | Verified on PostgreSQL `18.6`; PostgreSQL `17` CI pending (`EXT-02`)     |
| **Dependency Security Posture** | **`0` Critical, `0` High, `3` Moderate** production advisories                                                                                                                              | Local `pnpm audit --prod`; CI gate pending (`EXT-03`)                    |
| **C2 Registry Parity**          | **`14 / 14`** commands aligned across Backend ↔ Frontend ↔ Rust Agent                                                                                                                       | Linux unit/E2E verified; live Windows host execution pending (`EXT-04`)  |
| **Build Determinism**           | Backend (`940` compiled files in `apps/backend/dist/`) and Frontend (`25` files in `apps/frontend/dist/`, main chunk `200.40 kB` / `65.90 kB` gz) byte-identical across Tier 0G and Tier 0H | Local Node.js `22.x` + `pnpm 9.15.9`; container build pending (`EXT-01`) |

---

## 2. Cryptographic Digests — Lockfiles, Schema, Installer & Infrastructure Inputs

| Artifact Path                                         | Role                                                                   | SHA-256 Digest                                                     | Verification State                                     |
| ----------------------------------------------------- | ---------------------------------------------------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------ |
| `pnpm-lock.yaml`                                      | Authoritative workspace JS/TS dependency lockfile                      | `bbb4ca39ae38db7bfb0faa1530dae5fcafdf19513b846b37831dad0602363630` | Verified live (Tier 0H)                                |
| `apps/agent/Cargo.lock`                               | Authoritative Rust Windows agent dependency lockfile                   | `3eb99a5cd8faedf87126492d040bc3758ee3d73871e575836a7515246540d2cd` | Verified live (Tier 0H)                                |
| `apps/backend/prisma/schema.prisma`                   | Authoritative Prisma 7 data model & RLS schema source                  | `44cb3c7aed5eb867d2481b07c54ceaf574a7d2ffe41c8104a01e33a482a2e1ec` | Verified live (Tier 0H)                                |
| `apps/agent/installer/windows/veyonix-agent.wxs`      | WiX v4 MSI definition (`run --service`, `T0G-WIN-001` fixed)           | `1a5a90957cdf08473883748eb870332181e763a328cef3ac722e8e837a4b4718` | Verified live (Static only; `EXT-04` pending)          |
| `apps/agent/installer/windows/build-and-sign-msi.ps1` | MSI build + Authenticode signing script (`T0G-WIN-002` fixed)          | `cc0122a301c4292d696ddfd30365a4f9e38ec07051eede2f034c1aa94f5297de` | Verified live (Static only; `EXT-04`/`EXT-05` pending) |
| `apps/backend/Dockerfile`                             | Multi-stage backend + migrator production Dockerfile                   | `ebf5989ff33158f6b07c422c96aa2a4c189f1796d47ab2735973333826577278` | Verified live (`EXT-01` Docker build pending)          |
| `docker-compose.yml`                                  | Local/staging multi-service runtime composition                        | `d9829eb0915ff928c90fdeb01d6f7b3197a3ace3fd1997ded7731a16410b502b` | Verified live (`EXT-01` Docker boot pending)           |
| `.github/workflows/ci.yml`                            | CI/CD pipeline (PG 17, Redis 7, Docker, Rust, frontend, backend)       | `c1a0912bc6aa7ebf5c5ce000237c852d7b778be49bb40969289b49566c1ad607` | Verified live (`EXT-03` CI run pending)                |
| `infra/docker/postgres/init.sql`                      | PostgreSQL bootstrap SQL                                               | `16db5f775557f0a71a49b2c7d528a93d08325df254c82b298444a5ce4e3198a9` | Verified live (`EXT-01`/`EXT-02` pending)              |
| `infra/docker/postgres/02-provision-roles.sh`         | Least-privilege `veyonix_runtime` & `veyonix_maintenance` provisioning | `ed7bc49c145255e2e70388f5169abada467249eddcd6ccdcdc4f6f3e1a5851c2` | Verified live (`EXT-01`/`EXT-02` pending)              |
| `infra/docker/redis/redis.conf`                       | Hardened Redis runtime config                                          | `118220a55c07300079ea76b89898b76974417c2b36005738abdc8e62aa768e5`  | Verified live (`EXT-01`/`EXT-02` pending)              |

---

## 3. Cryptographic Digests — All 12 Database Migrations (`apps/backend/prisma/migrations/`)

|   # | Migration Directory                                               | Commit Boundary           | SHA-256 (`migration.sql`)                                          |
| --: | ----------------------------------------------------------------- | ------------------------- | ------------------------------------------------------------------ |
|   1 | `20261210000000_init_baseline`                                    | Historical (`<= b7adc88`) | `2052daf5710852d4768677fd2351f5a46026d79ad5c12fcaed6eac226aa72ae9` |
|   2 | `20261210180000_phase1_security_and_integrity`                    | Historical (`<= b7adc88`) | `a2477534b1c0e80c7d91f567bb38766a662eeaade44d1a2c466e79a535e0ffef` |
|   3 | `20261210190000_add_organization_product_edition`                 | Historical (`<= b7adc88`) | `0aa6a1202d7d8d7ce1a3829c7b40bef713e8c5b043ee7ba99ca6122f930fda58` |
|   4 | `20261212000000_phase2b_hierarchy_ed25519_commands_telemetry_rls` | Historical (`<= b7adc88`) | `7312a4c0408a67d6b34407376748ab83cceffddada6d3f833a63e2fd725cfc1d` |
|   5 | `20261213000000_ira002_policy_assignment_isolation`               | Commit 1 (`feat(db)`)     | `588c8e3bf023c4fea65d96482fcceada0b1aa410ffd245c4d372f96f2ed50107` |
|   6 | `20261213010000_ira001_runtime_rls_and_role`                      | Commit 1 (`feat(db)`)     | `d8bae7a41ad2033e7fcabe03ff1048ed62585b8b8eb566b1d7ab09deaee34d4d` |
|   7 | `20261213020000_ira009_session_organization_binding`              | Commit 1 (`feat(db)`)     | `e6500b3b9daa14b957fb094533ed51823684725961516c02d969d8551d9c182d` |
|   8 | `20261213030000_ira001_partition_rls_and_function_hardening`      | Commit 1 (`feat(db)`)     | `0dafae682ef7bf996765a513b779c7bc0de8c1efa2d3e67c5673d4fde511b219` |
|   9 | `20261221000000_tier0c_security_remediation`                      | Commit 1 (`feat(db)`)     | `62cc8683420134b800f70f3713673de203dc6705d7d29fcffc1985f316ae6556` |
|  10 | `20261222010000_t0e_utc_timestamp_functions`                      | Commit 1 (`feat(db)`)     | `d0da99610dfe7d0372fc3f99672fcab3467e6356c3c058035a8b6f28d4182fe6` |
|  11 | `20261222020000_tier0f_hierarchical_rbac_and_privacy`             | Commit 1 (`feat(db)`)     | `1d0f8e18d78ded686d5e2068e39d0cbad4967ffa3c85e1f0fdcd56b68822c565` |
|  12 | `20261223000000_tier0g_security_hardening`                        | Commit 1 (`feat(db)`)     | `3cca8f6182c9ffed3d3717edc6065ed812bba0a7392f763026c3d7331b39fe91` |

---

## 4. Cryptographic Digests — Local Compiled Artifacts (`.gitignore`-Excluded)

> [!NOTE]
> Compiled output directories (`apps/backend/dist/`, `apps/frontend/dist/`, `apps/agent/target/`) are properly excluded by `.gitignore` and are **NOT** committed to Git. Their hashes are recorded here solely for deterministic build provenance.

| Compiled Artifact                                                 | Target / Format                                                  | Determinism / Signing Status                            | SHA-256 Digest                                                     |
| ----------------------------------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------ |
| `apps/backend/dist/server.js`                                     | Node.js ESM API server entrypoint (`940` files total in `dist/`) | Byte-deterministic locally                              | `56ead5717a55edac3f587df86704669a7ac1685d29f17b422b257dd1a1df7457` |
| `apps/backend/dist/worker.js`                                     | Node.js ESM BullMQ worker entrypoint                             | Byte-deterministic locally                              | `559fe8ce7f227cabe8d16120ff3d6aa84e443caa3de71a39cf2e01cd7ec444cc` |
| `apps/frontend/dist/index.html`                                   | Vite production HTML entrypoint (`25` files total in `dist/`)    | Byte-deterministic locally                              | `5fb650e67ef5e8a93b07ff131f94fb3ad4331ac5b13351518f16b09d3f3e9c75` |
| `apps/frontend/dist/assets/index-CYTLbM3B.js`                     | Main Vite production bundle (`200,397` bytes / `200.40 kB`)      | Byte-deterministic locally                              | `027416ad9f31cae60b1d68a938d1cc06b889024ca364b217f21870bd76fca97f` |
| `apps/agent/target/x86_64-pc-windows-gnu/debug/veyonix-agent.exe` | PE32+ Windows x86_64 GNU debug cross-compile                     | **UNSIGNED / DEBUG ONLY — NOT FOR ENDPOINT DEPLOYMENT** | `bc5b38bb8dda564a5b0ffdf3535f1711afdf4774f5d7f41550e3efba70102465` |

---

## 5. Unbuilt / Blocked Production Release Artifacts (Explicitly Absent)

To eliminate any ambiguity, the following production release artifacts **DO NOT EXIST** and have **NO** fabricated hashes:

| Artifact                                                                                | Required Gate      | Current Status            | Blocker                                                                      |
| --------------------------------------------------------------------------------------- | ------------------ | ------------------------- | ---------------------------------------------------------------------------- |
| Backend API Production OCI Image (`veyonix-backend:rc`)                                 | `EXT-01`           | **`NOT BUILT (BLOCKED)`** | No Docker Engine / Podman on workstation                                     |
| Backend Worker Production OCI Image (`veyonix-worker:rc`)                               | `EXT-01`           | **`NOT BUILT (BLOCKED)`** | No Docker Engine / Podman on workstation                                     |
| Backend Migrator Production OCI Image (`veyonix-migrator:rc`)                           | `EXT-01`           | **`NOT BUILT (BLOCKED)`** | No Docker Engine / Podman on workstation                                     |
| Native Windows MSVC Release Binary (`x86_64-pc-windows-msvc/release/veyonix-agent.exe`) | `EXT-04`           | **`NOT BUILT (BLOCKED)`** | No Windows 10/11 host with MSVC toolchain                                    |
| Authenticode-Signed Windows MSI (`veyonix-agent-0.1.0-x64.msi`)                         | `EXT-04`, `EXT-05` | **`NOT BUILT (BLOCKED)`** | No WiX v4 toolchain & no EV/OV signing certificate / RFC-3161 TSA            |
| Signed Production Update Manifest (`manifest.json` + Ed25519 signature)                 | `EXT-04`, `EXT-05` | **`NOT BUILT (BLOCKED)`** | Requires signed MSVC release binary + production Ed25519 release signing key |

---

## 6. Release Integrity Promotion Criteria

This manifest may be superseded by a `RELEASE CANDIDATE — PILOT APPROVED` manifest **only after**:

1. Owner executes the six ordered local commits from [Report 02](file:///home/vaed/Desktop/Veyonix/Veyonix-/docs/engineering/tier-0h-integration-and-gate-closure/02_SIX_COMMIT_FILE_MAPPING.md) and pushes `feat/hardening-and-roadmap` to GitHub.
2. `EXT-01`, `EXT-02`, and `EXT-03` pass in CI / Docker with PostgreSQL `17` and Redis `7`, publishing immutable OCI image digests (`sha256:...`).
3. `EXT-04` and `EXT-05` pass on native Windows 10/11 with MSVC release compilation, WiX v4 MSI packaging, EV/OV Authenticode signing + RFC-3161 timestamp verification, DPAPI ACL test execution, and live `sc.exe` / reboot / rollback verification.
4. `EXT-06`, `EXT-07`, `EXT-08`, and `EXT-09` pass with verified SMTP/Resend delivery, sustained 5m + 15m telemetry soak, off-host PITR restoration, and signed Institutional Legal/DPO approval.
