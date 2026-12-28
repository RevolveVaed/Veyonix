# 05 — Docker Engine & Compose Gate Execution (`EXT-01`)

**Workstream:** C — Docker Gate Closure  
**Gate ID:** `EXT-01`  
**Status:** **`BLOCKED`**

---

## 1. Live Host Capability Probe

Executed on `2026-12-23T07:22:00Z`:

- `command -v docker` → **`MISSING`**
- `command -v podman` → **`MISSING`**

Because no container runtime exists on this workstation, `EXT-01` cannot be executed locally. Static inspection of `apps/backend/Dockerfile` and `docker-compose.yml` is **NOT** treated as live container qualification.

---

## 2. Exact Owner-Authorized Closure Procedure

Once the 6 commits are integrated and pushed to a staging branch (or checked out on a Docker Engine + Compose v2 host), execute:

```bash
# Option A (Preferred): Automated GitHub Actions `docker` job in .github/workflows/ci.yml
# Option B (Manual on Docker host):
docker build --target production -f apps/backend/Dockerfile -t veyonix/backend:rc .
docker build --target migrator   -f apps/backend/Dockerfile -t veyonix/backend-migrator:rc .

# Verify non-root UID=1001, zero devDeps/source maps/secrets in production image:
docker run --rm --entrypoint sh veyonix/backend:rc -c 'test "$(id -u)" = "1001" && test -z "$(find /app -path "*/vitest/package.json" -o -name "*.map" -o -name ".env")"'

# Boot Compose stack with least-privilege runtime roles (owner DATABASE_URL strictly ONLY in migrator)
docker compose up -d postgres redis mailpit
docker compose run --rm migrator
docker compose up -d api worker

# Inspect live running containers:
docker exec veyonix-api id -u                       # Expect: 1001
docker exec veyonix-api env | grep "^DATABASE_URL=" # Expect: EMPTY (exit 1)
docker exec veyonix-worker env | grep "^DATABASE_URL=" # Expect: EMPTY (exit 1)
curl -fsS http://127.0.0.1:3000/health/ready        # Expect: 200
curl -fsS http://127.0.0.1:3001/health/ready        # Expect: 200

# Verify dumb-init SIGTERM clean exit 0 and zero secret leakage in logs:
docker kill --signal=TERM veyonix-api && test "$(docker wait veyonix-api)" = "0"
docker kill --signal=TERM veyonix-worker && test "$(docker wait veyonix-worker)" = "0"
```

## 3. Required Evidence to Flip `EXT-01` to `PASS`

- Production and migrator image SHA-256 IDs.
- Captured non-root UID (`1001`) and `env` check proving migration-owner `DATABASE_URL` is absent in running `api` and `worker` containers.
- Migration log applying all `12` migrations + `veyonix_verify_telemetry_partitions() = 0`.
- Live `/health/ready` `200` responses for API & Worker + `SIGTERM` exit code `0` for both containers + clean log secret scan.
