# 09 — Rust Agent and Supply-Chain Review

**Mission ID:** `VEYONIX-T0B-RG-01`
**Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, Node.js `22.24.0`, pnpm `9.15.9`
**Audit Date (UTC):** `2026-12-21`

---

## Executive Summary

The 18-crate Rust endpoint agent workspace passes **`cargo fmt --all -- --check`**, **`cargo clippy --workspace --all-targets --locked -- -D warnings`**, and **`cargo test --workspace --locked` (`88` passed, `0` failed, `1` pre-existing ignored doctest)** on Linux `x86_64` — **including after applying the `DEF-013` Windows import fix in `crates/enforcement-app/src/monitor.rs`**.

Key security & supply-chain findings:

- **100% of all `unsafe` Rust code (25 calls) is strictly isolated inside `apps/agent/crates/crypto/src/dpapi.rs`** (Win32 FFI for `crypt32`, `advapi32`, `kernel32`). Zero `build.rs` scripts exist anywhere in the workspace.
- **Zero plaintext secret/token/private-key logging** detected across all 18 crates.
- **`DEF-012` exact root cause confirmed:** 27 of 45 entries in `apps/agent/Cargo.toml [workspace.dependencies]` are unused via `workspace = true` (sub-crates declare versions/paths directly), generating 54 total warning lines across clippy + test runs (plus 2 unused `workspace.package` fields and 7 sub-crate unused dependency warnings).
- **`pnpm audit --prod --audit-level=low` reports `32 vulnerabilities found` (`1 critical`, `21 high`, `10 moderate`)** — up from the 29 cited in Phase 2A — dominated by `cross-spawn` (Windows cmd injection via `prisma`), `react-router` (`7.18.1`), `brace-expansion`, `js-yaml`, `minimatch`, `glob`, and `semver`.

---

## Investigation Scope

- Complete 18-crate workspace safety scan (`unsafe`, `build.rs`, `.unwrap()`/`.expect()`/`panic!()`, TLS flags, secret logging).
- `apps/agent/Cargo.toml` vs sub-crate `Cargo.toml` dependency inheritance audit (`DEF-012`).
- `apps/agent/Cargo.lock` (`342` packages) critical dependency version audit.
- Fresh execution of `cargo fmt`, `cargo clippy --locked -- -D warnings`, `cargo test --locked`.
- Full `pnpm audit --prod --audit-level=low` execution and advisory classification.

---

## Actual Findings

### 1. Rust Safety, Panic, TLS & Secret-Logging Audit

- **`unsafe` FFI localization:** Zero `unsafe` blocks outside `apps/agent/crates/crypto/src/dpapi.rs` (`25` calls strictly wrapping Win32 DPAPI & ACL APIs). See Report `05` for Win32 FFI hardening notes (`RtlSecureZeroMemory`, `FILE_FLAG_OPEN_REPARSE_POINT`).
- **`build.rs` scripts:** `0` across entire workspace (minimal build-time supply-chain execution surface).
- **Non-test `.unwrap()` / `.expect()` (`DEF-024`, P3):**
  - `crates/policy/src/compiler.rs:15,16,39,50` — 4 `.unwrap()` calls on JSON object/serialization assumptions.
  - `crates/policy/src/store.rs:56,83,120,128` — 4 `.unwrap()` calls after preceding checks (safe today, brittle under refactor).
  - `crates/websocket/src/connection.rs:41` — `.expect("system clock before UNIX_EPOCH")`.
- **TLS verification:** `config/agent.default.toml:8` defaults **`tls_verify = true`**. However, `crates/network/src/client.rs:45` allows `.danger_accept_invalid_certs(!tls_verify)` without emitting a loud security warning or blocking `tls_verify = false` in release builds.
- **Secret logging:** Automated scan found zero log statements emitting JWTs, enrollment tokens, Ed25519 private keys, or passwords.

### 2. Root Cause of `DEF-012` (P3 — Cargo Workspace Warnings)

`cargo clippy --workspace --all-targets --locked -- -D warnings` exited `0` (Cargo manifest warnings are separate from rustc/clippy lints) while printing:

- **27 unused `[workspace.dependencies]` entries** in `apps/agent/Cargo.toml` because sub-crates specify version/path strings directly rather than `*.workspace = true`: `aes-gcm`, `async-trait`, `clap`, `config`, `hkdf`, `ring`, `sled`, `tokio-cron-scheduler`, `tracing-subscriber`, `winreg`, and all 17 `veyonix-*` internal crates.
- **2 unused `[workspace.package]` fields:** `authors`, `license` (`Cargo.toml:27-28`).
- **7 unused direct sub-crate dependencies:** `veyonix-scheduler` (`veyonix-agent`), `thiserror` & `tokio` (`commands`), `chrono` (`config`), `veyonix-logging` (`core`), `tokio` (`enforcement`), `uuid` (`network`), `rand` (`storage`).
- _Note:_ `54` total `warning: unused workspace dependency` occurrences appear in the combined log because both `cargo clippy` and `cargo test` print the 27 warnings (`27 × 2 = 54`).

### 3. `Cargo.lock` Key Dependency Inventory (`342` packages)

| Crate                               | Locked Version         | Supply-Chain / Security Assessment                                                           |
| ----------------------------------- | ---------------------- | -------------------------------------------------------------------------------------------- |
| `ring`                              | `0.17.14`              | Current modern cryptography crate                                                            |
| `rustls` / `rustls-webpki`          | `0.23.42` / `0.103.13` | Current pure-Rust TLS stack                                                                  |
| `reqwest`                           | `0.12.28`              | Current HTTP client                                                                          |
| `tokio`                             | `1.52.3`               | Current async runtime                                                                        |
| `tokio-tungstenite` / `tungstenite` | `0.24.0`               | Behind latest upstream minor; evaluate upgrade for TLS/frame fixes                           |
| `hyper`                             | `1.10.1`               | Current HTTP/1+2 engine                                                                      |
| `sled`                              | `0.34.7`               | **Risk:** Legacy unmaintained beta embedded DB; plan migration to `redb` or SQLCipher/SQLite |
| `aes-gcm`                           | `0.10.3`               | Current RustCrypto AEAD                                                                      |
| `windows-service`                   | `0.7.0`                | Current SCM binding                                                                          |
| `winreg`                            | `0.52.0`               | Current Windows Registry binding                                                             |
| `sysinfo`                           | `0.32.1`               | Current process monitor crate                                                                |
| `clap`                              | `4.6.1`                | Current CLI parser                                                                           |
| `serde`                             | `1.0.228`              | Current serialization                                                                        |

> **`cargo-audit` / `cargo-deny`:** Not installed locally; add both to CI for automated RustSec advisory checks.

### 4. `pnpm audit --prod --audit-level=low` Summary (`32` Vulnerabilities)

| Severity     |  Count | Affected Packages (Sample Advisories & Paths)                                                                                                                                                                                                                                                                                                                                                                           |
| ------------ | -----: | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Critical** |  **1** | `cross-spawn` (`>=7.0.0 <7.1.0` -> `>=7.1.0`, `GHSA-ghv9-86vm-4v8m`, Windows batch cmd injection via `apps/backend > @prisma/client@7.10.1 > prisma@7.10.1`)                                                                                                                                                                                                                                                            |
| **High**     | **21** | `cross-spawn` (`GHSA-m6qr-m48x-3xhh`, `GHSA-w3gc-668g-rf8f` via `prisma`), `react-router` (`7.18.1` via `apps/frontend > react-router-dom@7.18.1`: `GHSA-qwww-vcr4-c8h2`, `GHSA-x8j4-g9rr-8j87`, turbo-stream prototype pollution, patched `>=7.18.3`), `brace-expansion` (6×2 high DoS advisories via `packages/eslint-config`), `js-yaml` (`GHSA-5p4m-2wfm-xmqj`, `GHSA-2883-xcg3-v3hh` via `packages/eslint-config`) |
| **Moderate** | **10** | `react-router` (`GHSA-mjj8-rxh9-q8f5`, `GHSA-7m2v-44vx-v55w`, `GHSA-8wpx-2pj4-ggvx`, patched `>=7.18.4`), `semver` (`GHSA-rfgr-cjwv-66j6`, `>=7.0.0 <7.8.6` via `bullmq`/`fastify`/`jsonwebtoken` & `<6.3.2` via `eslint-config`), `minimatch` (2× via `eslint-config`), `glob` (1× via `eslint-config`), `brace-expansion` (2× via `eslint-config`)                                                                    |

> **Important triage:** Notice `packages/eslint-config` (build/dev tooling) and `prisma` CLI (pulled transitively via `@prisma/client` metadata) account for the majority of advisories, while **`react-router@7.18.1`** affects the frontend runtime bundle and **`semver@7.8.5`** affects backend runtime deps (ReDoS in range parsing). Also note **`DEF-011`:** `packages/eslint-config` pins `@typescript-eslint@^7.0.0` + `eslint@8.57.0` with backend `typescript@5.9.3`.

---

## Evidence References

- Rust check output: `steps/3474/output.txt` (`2026-12-21T09:00:29Z`, `FMT_EXIT=0`, `CLIPPY_EXIT=0`, `TEST_EXIT=0`, `88` passed, `0` failed, `1` ignored doctest).
- `pnpm audit --prod --audit-level=low` output: `steps/3476/output.txt` + parsed summary `steps/3484/output.txt`.

---

## Relevant Files and Source Locations

- `apps/agent/Cargo.toml:27-83` (`DEF-012`)
- `apps/agent/Cargo.lock` (`342` packages)
- `apps/agent/crates/crypto/src/dpapi.rs` (only file with `unsafe` blocks)
- `apps/agent/crates/policy/src/{compiler,store}.rs` & `crates/websocket/src/connection.rs:41` (`DEF-024`)
- `apps/agent/crates/network/src/client.rs:42-46` (`danger_accept_invalid_certs`)
- `packages/eslint-config/package.json` (`DEF-011` + transitive audit advisories)
- `apps/frontend/package.json` (`react-router-dom@7.18.1`)

---

## Commands Executed

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check                                       # FMT_EXIT=0
cargo clippy --workspace --all-targets --locked -- -D warnings   # CLIPPY_EXIT=0
cargo test --workspace --locked                                  # TEST_EXIT=0 (88/88, 1 ignored)
pnpm audit --prod --audit-level=low                              # 32 vulnerabilities (1C/21H/10M)
```

---

## Results

- Rust workspace (Linux `x86_64`): **PASS** (`88` passed, `0` failed, `1` ignored doctest in `crates/enforcement/src/engine.rs:13`).
- Rust Windows target: **BLOCKED** (`DEF-003`).
- `pnpm audit --prod`: **32 vulnerabilities** documented with real GHSA IDs and package paths.

---

## Limitations

- `cargo-audit` / `cargo-deny` / CycloneDX SBOM tools are not installed locally, so RustSec CVEs were not queried live.
- Binary release-profile size (`cargo build --release`) was not measured.

---

## Recommendations

1. Add `pnpm.overrides` (or direct upgrades) for `react-router-dom >=7.18.4`, `cross-spawn >=7.1.1`, and `semver >=7.8.6`; move `@veyonix/eslint-config` upgrades (`eslint 9` + `@typescript-eslint 8`) to clear both `DEF-011` and dev-tool advisories.
2. Convert sub-crate `Cargo.toml` entries to `*.workspace = true` and remove genuinely unused sub-crate deps to clear `DEF-012` cleanly.
3. Replace production `.unwrap()`/`.expect()` (`DEF-024`) with fallible `Result` returns; reject/warn on `tls_verify = false` in release builds.
4. Plan migration away from `sled 0.34.7` (unmaintained beta) to `redb` or SQLCipher/SQLite.
5. Add `cargo-audit` + `pnpm audit --prod` + SBOM generation to CI.

---

## Acceptance Criteria

- [x] Complete 18-crate safety, FFI, panic, TLS, secret-logging, and lockfile review completed.
- [x] Fresh `cargo fmt`/`clippy`/`test --locked` passed after `DEF-013` fix.
- [x] `DEF-012` root cause and `pnpm audit` 32 advisories documented with exact references.
- [ ] `cargo-audit` and high/critical npm advisory remediations verified in CI.
