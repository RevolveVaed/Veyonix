# 08 — External Infrastructure Qualification Audit

**Workstream:** G — External Infrastructure Qualification  
**Host Probe Timestamp (UTC):** `2026-12-23T06:06:00Z`  
**Honesty Rule:** Zero unavailable external gates have been converted to `PASS` based on local substitutes or static inspection.

---

## 1. Authoritative Section 17 External Qualification Matrix

|   # | Qualification Gate                          | Tier 0F Status | Tier 0G Status | Observed Host Evidence                                                                    | Exact Closure Requirement                                                                                                                                                                                                       |
| --: | ------------------------------------------- | -------------- | -------------- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|   1 | **Docker Engine & Compose**                 | `BLOCKED`      | **`BLOCKED`**  | `docker=MISSING`, `podman=MISSING`                                                        | Run on Docker-enabled host/CI: build `production` & `migrator` targets, boot Compose stack, verify `env` excludes owner `DATABASE_URL` in API/Worker, test `dumb-init` SIGTERM exit `0`                                         |
|   2 | **Exact PostgreSQL 17 + Redis 7**           | `BLOCKED`      | **`BLOCKED`**  | Host provides `psql 18.6` and `redis-server 8.0.6` only                                   | Run `.github/workflows/ci.yml` `integration-tests` matrix (`postgres:17-alpine` + `redis:7-alpine`) across all 12 migrations, RLS, SCRAM-SHA-256, Lua scripts & queues                                                          |
|   3 | **Live GitHub Actions CI Run**              | `BLOCKED`      | **`BLOCKED`**  | `gh=MISSING`; Git commits & GitHub pushes strictly prohibited without owner authorization | Authorize structured commits + push to non-`main` branch and execute all 7 jobs in `.github/workflows/ci.yml`                                                                                                                   |
|   4 | **Native Windows 10/11 VM Runtime**         | `BLOCKED`      | **`BLOCKED`**  | Linux host; `wix=MISSING`, `wixl=MISSING`, MSVC absent, no Windows VM                     | Run `rust-agent (windows-latest)` CI job + build WiX v4 MSI + execute VM checklist `W-01..W-08` (SCM service start via `run --service`, live DPAPI, NTFS ACLs, Defender active `hosts.rs`, signed update + rollback, uninstall) |
|   5 | **Production Authenticode Certificate**     | `BLOCKED`      | **`BLOCKED`**  | `osslsigncode=MISSING`, `ENV_SIGNING_SET=NO`                                              | Provision institutional EV/OV certificate (HSM/Key Vault/Trusted Signing) and execute `build-and-sign-msi.ps1 -RequireSigning`                                                                                                  |
|   6 | **External Email Provider (SMTP / Resend)** | `BLOCKED`      | **`BLOCKED`**  | `ENV_SMTP_SET=NO`, `ENV_RESEND_SET=NO`                                                    | Configure authorized staging SMTP/Resend sandbox with SPF/DKIM/DMARC and capture live TLS delivery + bounce handling evidence                                                                                                   |
|   7 | **5-Minute Sustained Telemetry Soak**       | `NOT RUN`      | **`NOT RUN`**  | Staging PG 17 + Redis 7 + API + Worker topology unavailable                               | Execute 5-minute sustained HTTP/WS telemetry soak on staging recording P50/P95/P99, RSS, PG pool, Redis memory, zero lost/duplicate events                                                                                      |
|   8 | **15-Minute Sustained Telemetry Soak**      | `NOT RUN`      | **`NOT RUN`**  | Staging PG 17 + Redis 7 + API + Worker topology unavailable                               | Execute 15-minute sustained multi-tenant HTTP/WS soak on staging                                                                                                                                                                |
|   9 | **Institutional Privacy / DPO Sign-Off**    | `BLOCKED`      | **`BLOCKED`**  | Organizational/legal review outside engineering sandbox                                   | Obtain formal DPO & institutional legal counsel review of DPDP notices, consent records, retention schedules, and backup-expiry language                                                                                        |

---

## 2. Verified Local Substitute Evidence (Explicitly Non-Equivalent to External Gates)

To reduce engineering uncertainty while external infrastructure remains unavailable, Tier 0G executed the following against **local disposable SCRAM-SHA-256 PostgreSQL 18.6 + authenticated Redis 8.0.6 (`infra/docker/redis/redis.conf`)**:

- All **12** migrations (empty DB + incremental `1..10 -> 11 -> 12` + double-seed idempotency) → **`PASS`**.
- `pg_dump -Fc` + `pg_basebackup` + `pg_restore` disaster recovery revalidation → **`PASS`**.
- Live compiled ESM `dist/server.js` failure injection (`TZ=Asia/Kolkata`, Redis kill → `503`, Redis restart → `200`, `SIGTERM` → exit `0`, zero leaked secrets) → **`PASS`**.
- Rust `x86_64-pc-windows-gnu` strict Clippy (`0` warnings) & PE32+ cross-link → **`PASS` (cross-compile only; NOT native Windows VM qualification)**.
