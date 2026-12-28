# Runbook 03 — Security Incident Response (Credential, Session, Tenant & Token Compromise)

**System:** Veyonix Control Plane & Endpoint Fleet
**Severity:** P0 / P1 Security Incident

---

## 1. Triage & Immediate Containment Matrix

| Incident Type                                                                  | Immediate Action                                                                                                                                                                                                                      | Verification                                                                            |
| ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Compromised user account / leaked JWT                                          | Revoke all user sessions (`POST /api/v1/auth/sessions/revoke` or revoke all rows in `public."sessions"` + `public."refresh_tokens"` + `RedisSessionCache.invalidateAllUserSessions`) and deactivate user (`users."isActive" = false`) | Subsequent API calls with old JWT return `401`; `/api/v1/auth/refresh` returns `401`    |
| Refresh token reuse alert (`TOKEN_REUSE_DETECTED`)                             | Control plane automatically revokes the entire token family and user sessions; inspect `audit_logs` for actor IP, User-Agent, and timeline                                                                                            | Confirm zero active `public."sessions"` (`"revokedAt" IS NULL`) remain for victim user  |
| Compromised endpoint device                                                    | Execute Runbook 06 (Emergency Device Revocation) immediately                                                                                                                                                                          | WebSocket closed with `4403`; Redis revocation key set; DB `devices.status = 'REVOKED'` |
| Suspected `JWT_ACCESS_SECRET` / `JWT_REFRESH_SECRET` / `JWT_AGENT_SECRET` leak | Rotate affected secret in secrets manager, rolling-restart API & Worker instances; revoke all sessions/refresh tokens (user secrets) or force Ed25519 re-auth (agent secret)                                                          | All tokens signed with old secret fail signature verification (`401`)                   |
| Suspected `REDIS_PASSWORD` or DB role credential leak                          | Rotate `veyonix_runtime` / `veyonix_maintenance` / `veyonix` / Redis passwords; restart API & Worker with rotated secrets                                                                                                             | Old credentials rejected with auth failure                                              |
| Suspected cross-tenant data access                                             | Preserve `audit_logs` and API logs; enable Legal Hold on affected orgs (`PUT /api/v1/organizations/:id/privacy/retention-policies`); verify `RLS_ENFORCE_RUNTIME_ROLE=true` and `veyonix_verify_telemetry_partitions() = 0`           | Confirm runtime connects strictly as `veyonix_runtime` (`NOBYPASSRLS`)                  |

---

## 2. Evidence Preservation (Do NOT Destroy Forensics)

1. **Before modifying or purging anything**, enable `legalHold = true` on affected organizations' retention policies (`TELEMETRY_ACTIVITY`, `TELEMETRY_HOST_METRICS`, `DEVICE_COMMANDS`, `AUDIT_LOGS`) so scheduled BullMQ retention cleanup cannot prune evidence.
2. Export immutable `audit_logs` and structured Pino API/worker JSON logs (correlated by `requestId` / `x-request-id`) for the incident window `[T - 24h, T + 2h]`.
3. Never log or paste raw secrets, private keys, or session tokens into incident tickets.

---

## 3. JWT Secret Rotation Procedure

1. Generate new cryptographically random ≥64-byte hex secrets (`openssl rand -hex 64`) for `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, and/or `JWT_AGENT_SECRET`.
2. Update secrets manager and redeploy API and Worker instances.
3. For user token secret rotation:
   - Revoke active sessions and refresh tokens in PostgreSQL (using actual Prisma-mapped tables `public."sessions"` and `public."refresh_tokens"`, which use nullable `"revokedAt"`):
     ```sql
     UPDATE public."sessions"
       SET "revokedAt" = NOW(), "revokedReason" = 'INCIDENT_JWT_SECRET_ROTATION'
       WHERE "revokedAt" IS NULL;
     UPDATE public."refresh_tokens"
       SET "revokedAt" = NOW()
       WHERE "revokedAt" IS NULL;
     ```
   - Notify users to re-authenticate.
4. For `JWT_AGENT_SECRET` rotation:
   - Existing device Ed25519 keypairs remain valid; upon receiving `401` on next heartbeat or WS reconnect, legitimate agents automatically complete Ed25519 challenge-response (`/api/v1/agent/auth/challenge` + `/verify`) and obtain a newly signed JWT.
5. Verify `/metrics` (`veyonix_auth_failures_total`) stabilizes after transient re-authentication wave.

---

## 4. Post-Incident Review Requirements

- Document root cause, blast radius, affected tenants, detection latency, and containment latency within 48 hours.
- Add an automated regression test in `apps/backend/tests/` or `apps/agent/` proving the exploited vector is permanently closed.
