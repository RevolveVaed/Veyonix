# 06 — pgAdmin Credential Hardening Report (Workstream E)

**Finding Addressed:** `T0I-DOCKER-001` (Weak Default `PGADMIN_DEFAULT_PASSWORD:-admin`)  
**Modified / Added Files:** `docker-compose.yml`, `docker-compose.tools.yml` (new, SHA-256 `212afb4e09529f9e4995cdaa97d2d3fd8e6e81b30a6aac5bf3e68fcd3fe722ac`), `apps/backend/.env.example`  
**Local Static Validation:** **`PASS`**

---

## 1. Complete Elimination of Weak Default Credentials

Audit of the entire repository (`grep -rn PGADMIN`) confirmed `docker-compose.yml:80-81` was the sole location containing `${PGADMIN_DEFAULT_EMAIL:-admin@veyonix.com}` and `${PGADMIN_DEFAULT_PASSWORD:-admin}`.

### Implemented Overlay Isolation Design

1. **Removed `pgadmin` and `redis-insight` from `docker-compose.yml`:** Core Compose now contains strictly `postgres`, `redis`, `mailpit`, `migrate`, `api`, and `worker`. Core startup **never** prompts for or requires `PGADMIN_DEFAULT_PASSWORD`.
2. **Created optional developer overlay `docker-compose.tools.yml`:**
   - Activated ONLY explicitly for local development:
     ```bash
     docker compose -f docker-compose.yml -f docker-compose.tools.yml up -d
     ```
   - Enforces fail-closed mandatory environment interpolation (zero `:-` fallbacks):
     - `PGADMIN_DEFAULT_EMAIL: ${PGADMIN_DEFAULT_EMAIL:?PGADMIN_DEFAULT_EMAIL is required when using docker-compose.tools.yml}`
     - `PGADMIN_DEFAULT_PASSWORD: ${PGADMIN_DEFAULT_PASSWORD:?PGADMIN_DEFAULT_PASSWORD is required when using docker-compose.tools.yml}`
   - Binds both dev GUIs strictly to loopback (`127.0.0.1:${PGADMIN_PORT:-5050}:80` and `127.0.0.1:${REDIS_INSIGHT_PORT:-5540}:5540`) rather than all interfaces (`0.0.0.0`).
3. **Documented empty commented placeholders in `apps/backend/.env.example`:**
   - `# PGADMIN_DEFAULT_EMAIL=` and `# PGADMIN_DEFAULT_PASSWORD=` with explicit warning that `.env` remains `.gitignore`-excluded (verified at `.gitignore:15`) and core startup does not require these variables.

---

## 2. Verification Evidence (`step-4856`)

- `grep -c PGADMIN docker-compose.yml` → `0`.
- Python static YAML check confirmed `:?` fail-closed guards, zero `:-` fallbacks, and `127.0.0.1:` loopback port bindings in `docker-compose.tools.yml`.
- CI `docker` job in `.github/workflows/ci.yml` explicitly asserts both: core `docker compose --profile app config` succeeds without `PGADMIN_DEFAULT_PASSWORD`, AND `docker compose -f docker-compose.yml -f docker-compose.tools.yml config` fails closed without `PGADMIN_DEFAULT_PASSWORD`.
