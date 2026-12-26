# Runbook 11 — Disaster Recovery & External Release Qualification Gate Closure

**System:** Veyonix Full Platform (Control Plane + Frontend + Rust Windows Agent)
**Current Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## 1. Honest External Qualification Gate Register (`EXT-01` through `EXT-09`)

Local Linux engineering verification (PostgreSQL 18.6, Redis 8.0.6, Node 22.24, Rust Linux + Windows-GNU cross-check) CANNOT substitute for real external target infrastructure. All nine gates below MUST pass with archived evidence before removing the `NOT FOR PRODUCTION DEPLOYMENT` classification:

| Gate ID  | Target Verification                                                                  | Current Status                                                 | Closure Procedure                                                                                                                                                                |
| -------- | ------------------------------------------------------------------------------------ | -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EXT-01` | Production Docker builds (`production` + `migrator` targets) & Compose orchestration | **BLOCKED** (no Docker daemon on local workstation)            | Push branch after owner approval; verify GitHub Actions `docker` job passes both image hygiene & Compose migration-failure gating                                                |
| `EXT-02` | PostgreSQL 17 + Redis 7 live migrations, RLS, integration & E2E suites               | **BLOCKED** (local host has PG 18.6 & Redis 8.0.6)             | Verify GitHub Actions `integration-tests` matrix leg (`pg_version: '17', redis_version: '7'`) passes 100%                                                                        |
| `EXT-03` | Full 7-job GitHub Actions CI execution on `feat/hardening-and-roadmap`               | **NOT RUN** (remote push not authorized)                       | Execute owner-approved push / Draft PR; archive green run URL and job logs                                                                                                       |
| `EXT-04` | Native Windows MSVC compilation & Windows 10/11 SCM service runtime (`VeyonixAgent`) | **BLOCKED** (Linux host; GNU cross-check ≠ MSVC runtime)       | Verify GitHub Actions `rust-agent (windows-latest)` + install on real Windows 10/11 VM, verify SCM StartPending→Running→StopPending→Stopped, DPAPI ACLs, hosts & app enforcement |
| `EXT-05` | Real WiX v4.0.6 MSI build, install, upgrade & uninstall on Windows                   | **BLOCKED** (requires Windows + WiX v4)                        | Verify `rust-agent (windows-latest)` unsigned MSI build + test clean install, major upgrade, and uninstall on Windows VM                                                         |
| `EXT-06` | Production Authenticode EV/OV signing + offline Ed25519 manifest signing             | **BLOCKED** (requires organization signing cert & offline key) | Execute Runbook 04 on offline signing workstation; verify SmartScreen/Authenticode + agent `updater` end-to-end                                                                  |
| `EXT-07` | External email provider delivery (SPF/DKIM/DMARC via Resend/SES/SMTP)                | **BLOCKED** (no external provider credentials locally)         | Configure staging DNS + provider secret; verify registration email verification & password reset delivery end-to-end                                                             |
| `EXT-08` | Staging-grade sustained multi-node load, soak & failover test                        | **NOT RUN** (local single-host benchmark ≠ staging cluster)    | Run ≥2-node API + standalone Worker + PG 17 + Redis 7 staging soak test with multi-node WS pub/sub failover                                                                      |
| `EXT-09` | Off-host PostgreSQL PITR / encrypted backup restoration drill                        | **BLOCKED** (requires external backup storage + target host)   | Execute Runbook 01 to a clean separate PostgreSQL 17 host and confirm RPO/RTO & RLS checks pass                                                                                  |

---

## 2. Full Site Disaster Recovery (DR) Sequence

In the event of complete primary host/region loss:

1. **Provision clean infrastructure** (PostgreSQL 17, Redis 7 with `redis.conf`, secrets manager populated with fresh/recovered secrets).
2. **Restore PostgreSQL** from latest off-host encrypted backup + WAL archive (Runbook 01) and run all post-restore RLS / partition / role checks.
3. **Verify migrations** (`PROCESS_ROLE=migration` `prisma migrate status`).
4. **Deploy API & Worker containers** from immutable release image digest (with `DATABASE_RUNTIME_URL`, `DATABASE_MAINTENANCE_URL`, `RLS_ENFORCE_RUNTIME_ROLE=true`, NEVER `DATABASE_URL`).
5. **Validate readiness & security probes** (`/health/live`, `/health/ready`, authenticated `/api/v1/users/me`, `/metrics` Bearer auth).
6. **Cut over DNS / TLS ingress**; Windows endpoint agents automatically resume Ed25519 challenge-response auth, re-establish WebSockets with jittered backoff, and flush encrypted sled telemetry WALs with zero data loss!
7. **Post-DR verification:** Confirm all previously revoked devices remain `REVOKED` in PostgreSQL (and therefore rejected even with empty Redis cache), verify scheduled BullMQ repeatable jobs re-register, and audit telemetry partition continuity.
