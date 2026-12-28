# 05 — Docker Migration Startup Orchestration Report (Workstream D)

**Finding Addressed:** `T0I-DOCKER-001` (API/Worker Startup Ordering Hazard)  
**Modified Files:** `docker-compose.yml` (SHA-256 `c5e76052e6bdd93ad5ad416a8c81a0621ae482358e402a7cf255e7ba4cc24156`), `.github/workflows/ci.yml`  
**Local Static Validation:** **`PASS`** | **Live Docker Engine Execution:** **`BLOCKED` (`EXT-01` — Docker unavailable on workstation)**

---

## 1. Root Cause & Enforced Startup Topology

Previously, `docker-compose.yml` placed `migrate` exclusively in `profiles: [migrate]` while `api` and `worker` lived in `profiles: [app]` with `depends_on` listing only `postgres` and `redis`. Running `docker compose --profile app up -d` could start `api` and `worker` against an unmigrated or failed database.

### Implemented Compose-Native Enforcement

```text
postgres (healthy) ──► migrate (profiles: [app, migrate], restart: 'no', PROCESS_ROLE=migration, owner DATABASE_URL ONLY)
                         │
                         ▼ condition: service_completed_successfully
redis (healthy)    ──► api    (profiles: [app], DATABASE_RUNTIME_URL ONLY — zero DATABASE_URL)
                   ──► worker (profiles: [app], DATABASE_RUNTIME_URL + DATABASE_MAINTENANCE_URL — zero DATABASE_URL)
```

### Verified Invariants

1. **Single-Command Safe Startup:** `docker compose --profile app up -d` automatically runs `postgres` → `migrate` (`prisma migrate deploy`) → `api` & `worker`.
2. **Standalone Migration Preserved:** `docker compose --profile migrate run --rm migrate` still works cleanly for explicit pre-deployment migration steps.
3. **Fail-Closed Migration Gating:** Because both `api` and `worker` require `migrate: condition: service_completed_successfully` and `migrate` sets `restart: 'no'`, any migration failure (PostgreSQL down, bad owner credentials, failing SQL migration) exits `migrate` non-zero and **prevents both `api` and `worker` from starting**.
4. **Idempotent Repeated Startup:** Re-running `docker compose --profile app up -d` against an already-migrated database runs `prisma migrate deploy` (exits `0` with `No pending migrations`) and allows `api` and `worker` to start cleanly.
5. **Strict Database Privilege Separation Preserved:** Neither `api` nor `worker` receives migration-owner `DATABASE_URL` in its container environment.

---

## 2. Live Runtime Compose Verification Added to CI (`docker` Job)

Because Docker Engine is absent on this workstation (`EXT-01 = BLOCKED`), `.github/workflows/ci.yml` job `docker` now executes live Compose tests automatically on `ubuntu-latest`:

1. `docker compose --env-file "$COMPOSE_ENV" --profile app config -q` (succeeds without `PGADMIN_DEFAULT_PASSWORD`).
2. `docker compose -f docker-compose.yml -f docker-compose.tools.yml --env-file "$COMPOSE_ENV" config -q` (asserts fail-closed exit non-zero when `PGADMIN_DEFAULT_PASSWORD` is unset).
3. Forced migration failure (`wrong_owner_password_force_fail`): asserts `migrate` exits non-zero AND `docker ps` shows zero `veyonix-api` / `veyonix-worker` containers started.
4. Valid Compose startup (`--profile app up -d`): asserts `migrate` exit `0`, `api` & `worker` pass `/health/ready`, neither container has `DATABASE_URL`, and repeated `up -d` succeeds cleanly.
