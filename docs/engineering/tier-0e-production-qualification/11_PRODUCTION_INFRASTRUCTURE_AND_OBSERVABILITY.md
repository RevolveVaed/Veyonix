# 11 — Production Infrastructure, Security Topology & Observability Specification

**Mission ID:** `VEYONIX-T0E-PRODUCTION-QUALIFICATION`  
**Workstream:** I — Production Infrastructure, Secrets, Network & Observability Readiness  
**Heartbeat Consistency & Runtime Instrumentation:** **`PASS`** (Re-verified across backend + updated `Dashboard.tsx` / `Devices.tsx`)

---

## 1. Recommended Production Deployment Topology (Pilot → 1,000–10,000 Devices)

Veyonix is intentionally architected as a **horizontally scalable modular monolith** without requiring Kubernetes or Kafka for initial deployment:

```text
  Windows Endpoints (Ed25519 + TLS 1.3)       Admin Browsers (HTTPS)
                 │                                       │
                 └───────────────┬───────────────────────┘
                                 ▼
              [ Reverse Proxy / Load Balancer (Nginx / Caddy / ALB) ]
              • TLS 1.2/1.3 termination (strict HSTS, valid CA cert)
              • Proxy Upgrade headers for /ws/v1/agent (60s+ read timeout)
              • TRUST_PROXY set to exact proxy CIDR (never broad wildcard)
              • Block external access to /metrics & worker :3001
                                 │
          ┌──────────────────────┼──────────────────────┐
          ▼                      ▼                      ▼
  [ Frontend Static ]     [ Veyonix API (×2) ]   [ Veyonix Worker (×1–2) ]
  Vite dist/ via CDN      dist/server.js :3000   dist/worker.js :3001
  or Nginx (199.88 kB     PROCESS_ROLE=api       PROCESS_ROLE=worker
  initial JS chunk)       veyonix_runtime ONLY   veyonix_runtime +
                          ZERO DATABASE_URL      veyonix_maintenance
                                 │                      │
                    ┌────────────┴──────────────────────┴────────────┐
                    ▼                                                ▼
       [ Managed PostgreSQL 17 ]                        [ Redis 7 (Dedicated) ]
       • SCRAM-SHA-256 + SSL/TLS required               • redis.conf + --requirepass
       • Separate roles: veyonix (migrator ONLY),       • maxmemory-policy noeviction
         veyonix_runtime, veyonix_maintenance           • appendonly yes (everysec)
       • Daily basebackup + continuous WAL PITR         • FLUSHALL/FLUSHDB/DEBUG disabled
       • One-shot `migrator` job runs on deploys ONLY   • Private VPC/subnet ONLY
```

---

## 2. Minimum Hardware & Scaling Matrix

| Deployment Tier                       | Target Devices | API Replicas                   | Worker Replicas              | PostgreSQL 17                                                                                          | Redis 7                                |
| ------------------------------------- | -------------: | ------------------------------ | ---------------------------- | ------------------------------------------------------------------------------------------------------ | -------------------------------------- |
| **Scaler Controlled Pilot**           |         `5–10` | `1×` (2 vCPU, 2 GB RAM)        | `1×` (1 vCPU, 1 GB RAM)      | 2 vCPU, 4 GB RAM, 50 GB SSD (daily backup + WAL)                                                       | 1 vCPU, 512 MB RAM (`maxmemory 256mb`) |
| **Single Campus / Small Institution** |      `100–500` | `2×` (2 vCPU, 2 GB RAM each)   | `1×` (2 vCPU, 2 GB RAM)      | 4 vCPU, 8 GB RAM, 200 GB NVMe + standby                                                                | 2 vCPU, 1 GB RAM (`maxmemory 512mb`)   |
| **Full Enterprise / Multi-Campus**    |  `1,000–5,000` | `2–4×` (4 vCPU, 4 GB RAM each) | `2×` (2 vCPU, 2 GB RAM each) | 8 vCPU, 32 GB RAM, 1 TB NVMe + HA replica + PgBouncer (session mode for RLS or tx-mode careful review) | 2 vCPU, 4 GB RAM (`maxmemory 2gb`)     |

> **PgBouncer Note:** Because Veyonix uses PostgreSQL `SET LOCAL` inside explicit transactions (`withOrgContext`, `withDeviceContext`), PgBouncer **transaction pooling** is compatible ONLY if prepared statements are disabled (`pool` settings verified) and no session-level GUCs are set outside transactions; verify explicitly in staging before placing PgBouncer in front of PostgreSQL.

---

## 3. Production Secret Inventory & Rotation Policy

| Secret                                                          | Consuming Process(es)                                      | Generation Requirement                           | Rotation Cadence                    |
| --------------------------------------------------------------- | ---------------------------------------------------------- | ------------------------------------------------ | ----------------------------------- |
| `POSTGRES_PASSWORD` (`veyonix` owner)                           | **`migrator` one-shot job ONLY** (NEVER `api` or `worker`) | ≥ 32 random chars                                | 90 days                             |
| `POSTGRES_RUNTIME_PASSWORD` (`veyonix_runtime`)                 | `api`, `worker`                                            | ≥ 32 random chars                                | 90 days                             |
| `POSTGRES_MAINTENANCE_PASSWORD` (`veyonix_maintenance`)         | `worker` ONLY                                              | ≥ 32 random chars                                | 90 days                             |
| `REDIS_PASSWORD`                                                | `redis`, `api`, `worker`                                   | ≥ 32 random chars                                | 90 days                             |
| `JWT_ACCESS_SECRET` / `JWT_REFRESH_SECRET` / `JWT_AGENT_SECRET` | `api`, `worker`                                            | Separate ≥ 64 hex chars (`openssl rand -hex 32`) | 180 days (or immediate on incident) |
| `METRICS_TOKEN`                                                 | `api`, Prometheus scraper                                  | ≥ 32 random chars (`x-metrics-token` header)     | 90 days                             |
| `SMTP_PASS` or `RESEND_API_KEY`                                 | `worker` ONLY                                              | Provider-issued scoped key                       | 90 days                             |
| TLS Certificates                                                | Reverse proxy + PostgreSQL/Redis TLS                       | Automated ACME / enterprise PKI                  | Auto-renew ≤ 60 days                |

---

## 4. Network Access Matrix (Least Privilege)

| Source                        | Destination                                                        | Port / Protocol           | Allowed?                                          |
| ----------------------------- | ------------------------------------------------------------------ | ------------------------- | ------------------------------------------------- |
| Public / Campus Network       | Reverse Proxy                                                      | `443/tcp` (HTTPS + WSS)   | **YES** (redirect `80→443`)                       |
| Reverse Proxy                 | `api`                                                              | `3000/tcp` (internal VPC) | **YES** (exclude `/metrics` from public routing!) |
| Prometheus Scraper (internal) | `api` (`/metrics` + `x-metrics-token`), `worker` (`/health/ready`) | `3000/tcp`, `3001/tcp`    | **YES** (internal VPC only)                       |
| `api` & `worker`              | PostgreSQL 17 (`5432`), Redis 7 (`6379`)                           | Private subnet ONLY       | **YES** (never expose `5432`/`6379` publicly)     |
| `worker`                      | External SMTP (`465`/`587`) or Resend HTTPS (`443`)                | Egress allowlist          | **YES**                                           |
| Windows Endpoints             | Control Plane (`https://<domain>`)                                 | Egress `443/tcp` ONLY     | **YES** (no inbound ports required on endpoints!) |

---

## 5. Observability, Health Probes & Alerting Matrix

### 5.1 End-to-End Heartbeat Threshold Consistency (Verified in Tier 0E)

`HEARTBEAT_HEALTHY_MINUTES=5` and `HEARTBEAT_DEGRADED_MINUTES=15` ([config/index.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/config/index.ts#L191-L192)) now propagate consistently from backend `classifyDeviceHeartbeat` through:

- `GET /api/v1/organizations/:orgId/dashboard/stats` → [Dashboard.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Dashboard.tsx) (`Healthy`, `Degraded`, `Offline` KPI cards & table badges)
- `GET /api/v1/organizations/:orgId/devices` → [Devices.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Devices.tsx) (`Heartbeat` column separated from lifecycle `Status`)

### 5.2 Exposed Prometheus Metrics ([metrics.registry.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/metrics/metrics.registry.ts)) & Critical Alerts

| Metric / Probe                                                | Alert Condition                                          | Severity        | Operator Action                                                                                               |
| ------------------------------------------------------------- | -------------------------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------- |
| `GET /health/ready` (API `:3000` & Worker `:3001`)            | Non-200 for `≥ 30s`                                      | **P0 Critical** | Inspect PG/Redis reachability; fail-closed is working as designed; restore backing store.                     |
| `veyonix_auth_failures_total{kind,reason}`                    | Spike `> 50/min` on `agent` or `user`                    | **P1 High**     | Investigate credential stuffing, revoked device reconnect storm, or expired clock skew.                       |
| `veyonix_ws_connected_agents`                                 | Sudden drop `> 30%` in `2 min`                           | **P1 High**     | Check proxy WebSocket timeouts, TLS cert expiry, or API restart/OOM.                                          |
| `veyonix_telemetry_events_ingested_total{outcome="accepted"}` | Drops to `0` while agents online `> 5 min`               | **P1 High**     | Verify DB partition existence (`veyonix_verify_telemetry_partitions()`), disk space, and API pool saturation. |
| `veyonix_worker_jobs_processed_total{status="failed"}`        | Sustained failure rate `> 5%` over `5 min`               | **P1 High**     | Inspect BullMQ DLQ, external SMTP/Resend status, and `email_verifications.lastError`.                         |
| `veyonix_commands_latency_seconds`                            | P95 `> 30s`                                              | **P2 Moderate** | Check WebSocket registry pub/sub in Redis and agent REST polling fallback.                                    |
| PostgreSQL `pg_stat_activity` / disk usage                    | Connections `> 80%` of `max_connections` or disk `> 75%` | **P1 High**     | Scale DB / prune old telemetry partitions per retention policy.                                               |

---

## 6. Deployment & Rollback Runbook

1. **Pre-Deploy:** Take on-demand logical backup (`pg_dump -Fc`) and verify `veyonix_verify_telemetry_partitions() = 0`.
2. **Migrate:** Run one-shot `migrator` image (`PROCESS_ROLE=migration`, `DATABASE_URL` owner role); confirm exit `0` and `prisma migrate status` clean.
3. **Rollout:** Rolling-update `worker` then `api` containers (`SIGTERM` graceful drain ≤ 10s), verifying `/health/ready === 200` on each replica before shifting traffic.
4. **Rollback:** Because all Phase 1–Tier 0E migrations are strictly **additive**, rollback of an application defect requires re-deploying the previous `api`/`worker` image tags without destructive schema rollback. Only restore from pre-deploy `pg_dump` / PITR if data corruption occurred.
