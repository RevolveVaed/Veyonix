# 12 — Reproducible Internal Release Candidate Manifest & Artifact Inventory

**Workstream:** K — Release Candidate Reproducibility  
**Distribution Classification:** **`INTERNAL ENGINEERING RELEASE CANDIDATE — UNSIGNED / NOT FOR PRODUCTION OR INSTITUTIONAL DEPLOYMENT`**  
**Git Tag Created:** **NONE** (Strictly prohibited without owner authorization)

---

## 1. Source Integrity & Reproducibility Verification

| Property                                                      | Verified Value                                                                                                        |
| ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Repository                                                    | `/home/vaed/Desktop/Veyonix/Veyonix-`                                                                                 |
| Branch                                                        | `feat/hardening-and-roadmap`                                                                                          |
| Base Commit HEAD                                              | `b7adc887ecc87611b4efaf32596fd13c556bfd57` (with uncommitted Tier 0B–0G working tree, `0` staged, `DIFF_CHECK=CLEAN`) |
| Versions (`backend` / `frontend` / `agent`)                   | `0.1.0` / `0.1.0` / `0.1.0`                                                                                           |
| Database Schema Migrations                                    | `12` (latest: `20261223000000_tier0g_security_hardening`)                                                             |
| `pnpm-lock.yaml` SHA-256                                      | `bbb4ca39ae38db7bfb0faa1530dae5fcafdf19513b846b37831dad0602363630`                                                    |
| `apps/agent/Cargo.lock` SHA-256                               | `3eb99a5cd8faedf87126492d040bc3758ee3d73871e575836a7515246540d2cd`                                                    |
| `apps/backend/prisma/schema.prisma` SHA-256                   | `44cb3c7aed5eb867d2481b07c54ceaf574a7d2ffe41c8104a01e33a482a2e1ec`                                                    |
| `apps/agent/installer/windows/veyonix-agent.wxs` SHA-256      | `1a5a90957cdf08473883748eb870332181e763a328cef3ac722e8e837a4b4718`                                                    |
| `apps/agent/installer/windows/build-and-sign-msi.ps1` SHA-256 | `cc0122a301c4292d696ddfd30365a4f9e38ec07051eede2f034c1aa94f5297de`                                                    |

### Build Determinism Proof (Clean Build 1 vs Clean Build 2)

Both `@veyonix/backend` (`tsc + tsc-alias`) and `@veyonix/frontend` (`vite build`) were built cleanly twice back-to-back and produced **100% identical byte-for-byte SHA-256 digests** across all verified entry artifacts!

---

## 2. Built Artifact Inventory (Zero Fabricated Digests)

| Artifact                                | Path / Status                                                     | Size                        | Measured SHA-256                                                   | Determinism              | Signature / Qualification Status                                                     |
| --------------------------------------- | ----------------------------------------------------------------- | --------------------------- | ------------------------------------------------------------------ | ------------------------ | ------------------------------------------------------------------------------------ |
| Backend API ESM Entry                   | `apps/backend/dist/server.js`                                     | `4.2 KB`                    | `56ead5717a55edac3f587df86704669a7ac1685d29f17b422b257dd1a1df7457` | **`YES`**                | Internal engineering build (`ESM`, `0` unresolved `@` aliases)                       |
| Backend Worker ESM Entry                | `apps/backend/dist/worker.js`                                     | `6.1 KB`                    | `559fe8ce7f227cabe8d16120ff3d6aa84e443caa3de71a39cf2e01cd7ec444cc` | **`YES`**                | Internal engineering build (`ESM`)                                                   |
| Frontend HTML Entry                     | `apps/frontend/dist/index.html`                                   | `<1 KB`                     | `5fb650e67ef5e8a93b07ff131f94fb3ad4331ac5b13351518f16b09d3f3e9c75` | **`YES`**                | Internal engineering build (`0` source maps)                                         |
| Frontend Main JS Bundle                 | `apps/frontend/dist/assets/index-CYTLbM3B.js`                     | `200.40 kB` (`65.90 kB` gz) | `027416ad9f31cae60b1d68a938d1cc06b889024ca364b217f21870bd76fca97f` | **`YES`**                | Internal engineering build (`0` mocks)                                               |
| Windows Agent Cross-Built Debug PE32+   | `apps/agent/target/x86_64-pc-windows-gnu/debug/veyonix-agent.exe` | `249 MB` (debug symbols)    | `bc5b38bb8dda564a5b0ffdf3535f1711afdf4774f5d7f41550e3efba70102465` | Cross-build (`--locked`) | **UNSIGNED internal GNU cross-compile — NOT MSVC release / NOT Authenticode signed** |
| Windows x64 Release MSI (`.msi`)        | **NOT BUILT (`BLOCKED`)**                                         | —                           | _(none — never fabricated)_                                        | —                        | **`BLOCKED`** — requires Windows MSVC + WiX v4 CLI + EV/OV cert                      |
| Docker `production` & `migrator` Images | **NOT BUILT (`BLOCKED`)**                                         | —                           | _(none — never fabricated)_                                        | —                        | **`BLOCKED`** — requires Docker Engine / GitHub Actions CI                           |

---

## 3. Machine-Readable Internal Release Candidate Manifest

```json
{
  "schemaVersion": "1.0.0",
  "releaseClassification": "INTERNAL_RELEASE_CANDIDATE_PARTIALLY_QUALIFIED",
  "productionApproved": false,
  "pilotApproved": false,
  "product": "Veyonix",
  "version": "0.1.0",
  "gitBranch": "feat/hardening-and-roadmap",
  "gitBaseHead": "b7adc887ecc87611b4efaf32596fd13c556bfd57",
  "workingTreeDirtyUncommitted": true,
  "builtAtUtc": "2026-12-23T06:22:30Z",
  "buildEnvironment": {
    "os": "linux/x86_64",
    "node": "v22.24.0",
    "pnpm": "9.15.9",
    "rustc": "1.100.1",
    "localPostgresVerified": "18.6 (SCRAM-SHA-256)",
    "localRedisVerified": "8.0.6 (authenticated redis.conf)"
  },
  "databaseSchema": {
    "migrationsCount": 12,
    "latestMigration": "20261223000000_tier0g_security_hardening",
    "schemaSha256": "44cb3c7aed5eb867d2481b07c54ceaf574a7d2ffe41c8104a01e33a482a2e1ec"
  },
  "lockfiles": {
    "pnpmLockSha256": "bbb4ca39ae38db7bfb0faa1530dae5fcafdf19513b846b37831dad0602363630",
    "cargoLockSha256": "3eb99a5cd8faedf87126492d040bc3758ee3d73871e575836a7515246540d2cd"
  },
  "artifacts": {
    "backendServerJs": {
      "path": "apps/backend/dist/server.js",
      "sha256": "56ead5717a55edac3f587df86704669a7ac1685d29f17b422b257dd1a1df7457",
      "deterministic": true
    },
    "backendWorkerJs": {
      "path": "apps/backend/dist/worker.js",
      "sha256": "559fe8ce7f227cabe8d16120ff3d6aa84e443caa3de71a39cf2e01cd7ec444cc",
      "deterministic": true
    },
    "frontendIndexHtml": {
      "path": "apps/frontend/dist/index.html",
      "sha256": "5fb650e67ef5e8a93b07ff131f94fb3ad4331ac5b13351518f16b09d3f3e9c75",
      "deterministic": true
    },
    "frontendMainBundleJs": {
      "path": "apps/frontend/dist/assets/index-CYTLbM3B.js",
      "sha256": "027416ad9f31cae60b1d68a938d1cc06b889024ca364b217f21870bd76fca97f",
      "deterministic": true
    },
    "windowsGnuDebugCrossExe": {
      "path": "apps/agent/target/x86_64-pc-windows-gnu/debug/veyonix-agent.exe",
      "sha256": "bc5b38bb8dda564a5b0ffdf3535f1711afdf4774f5d7f41550e3efba70102465",
      "signed": false,
      "productionEligible": false
    },
    "windowsMsi": { "status": "BLOCKED_NO_WINDOWS_WIX_OR_CERT" },
    "dockerImages": { "status": "BLOCKED_NO_DOCKER_ENGINE" }
  },
  "signatureStatus": "UNSIGNED_INTERNAL_ARTIFACT",
  "verificationSummary": {
    "totalTestsPassed": 307,
    "totalTestsFailed": 0,
    "totalTestsIgnored": 1,
    "prodCriticalHighAdvisories": 0,
    "prodModerateAdvisories": 3
  }
}
```
