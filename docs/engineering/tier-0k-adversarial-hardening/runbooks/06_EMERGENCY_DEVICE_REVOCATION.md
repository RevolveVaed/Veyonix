# Runbook 06 — Emergency Device Revocation & Lost/Stolen Endpoint Containment

**System:** Veyonix Control Plane + Rust Endpoint Agent
**Target Containment SLA:** < 5 seconds for online devices; fail-closed on next auth/heartbeat for offline devices.

---

## 1. When to Execute

- Stolen, lost, or physically compromised managed Windows laptop/workstation.
- Suspected tampering with local agent binary, hosts file, or DPAPI credential store.
- Decommissioning or repurposing an institutional endpoint.

---

## 2. Standard Revocation Procedure (Control Plane UI or API)

### Option A — Web Console

1. Sign in as an operator with `devices.manage` permission covering the device's Organization, Site, or Group scope.
2. Navigate to **Devices** → select target hostname → **Agent Detail**.
3. Click **Revoke Device** and confirm the dialog.

### Option B — Direct API Call

```bash
curl -sS -X POST \
  -H "Authorization: Bearer ${ADMIN_JWT}" \
  "${APP_BASE_URL}/api/v1/organizations/${ORG_ID}/devices/${DEVICE_ID}/revoke"
```

---

## 3. What Happens Under the Hood (Defense in Depth)

1. **PostgreSQL Source of Truth:** `devices.status` is updated to `'REVOKED'`, `revokedAt = NOW()`, and an immutable `audit_logs` entry (`DEVICE_REVOKED`) is recorded inside the organization RLS transaction.
2. **Redis Immediate Revocation Cache:** `${REDIS_KEY_PREFIX}revoked:device:{deviceId}` (default `veyonix:revoked:device:{deviceId}`) is written to Redis (`DEVICE_REVOCATION_CACHE_TTL`, default 24h) and a `session.revoke` event is published via `${REDIS_KEY_PREFIX}ws:broadcast` (`RedisConnectionRegistry.getBroadcastChannel()`) across all API nodes.
3. **Live WebSocket Termination:** Any API node holding an open `/ws/v1/agent` connection for that device immediately sends `session.revoke` and closes the socket with WebSocket close code **`4403`**.
4. **Agent-Side Response:** Receiving close code `4403` (or `session.revoke` frame, or HTTP `403` on heartbeat) causes `AgentOrchestrator` to halt reconnection loops and exit the service runtime rather than endlessly retrying.
5. **Re-Authentication Blocked:** Future calls to `/api/v1/agent/auth/challenge`, `/api/v1/agent/auth/verify`, `/api/v1/agent/heartbeat`, `/api/v1/agent/policy`, and `/api/v1/agent/telemetry/batch` are rejected with HTTP `401` (`DEVICE_REVOKED` from Redis revocation cache) or HTTP `403` (`DEVICE_INACTIVE` / `DEVICE_REVOKED` from PostgreSQL fallback).

---

## 4. Verification Steps

1. Confirm device status in UI or API shows `REVOKED` and `connectedOverWs: false`.
2. Confirm `audit_logs` contains `DEVICE_REVOKED` with actor ID, device ID, and UTC timestamp.
3. Verify any pending C2 commands for the device are no longer executed; cancel/expire if needed.
4. If the endpoint was **stolen** and still online prior to revocation, optionally issue `LOCK_DEVICE` _before_ revoking (only when policy authorizes immediate screen lock).

---

## 5. Re-Onboarding a Recovered Device

Revocation is **irreversible by design** for the revoked Ed25519 keypair:

1. Wipe or re-image the recovered endpoint (or delete `C:\ProgramData\Veyonix\data` as Administrator).
2. Mint a fresh single-use enrollment token (`POST /api/v1/organizations/:id/devices/tokens`, `maxUses: 1`, `expiresInDays: 1`).
3. Re-enroll the agent so a brand-new Ed25519 keypair and device record are generated.
