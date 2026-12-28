# Veyonix Administrative Policy Rollback & Trust Management API Specification

- **Mission:** `VEYONIX-T0M.9` (DEF-021 & DEF-022)
- **API Prefix:** `/api/v1`

---

## 1. Administrative Policy Rollback API (DEF-021)

### 1.1 `POST /api/v1/policies/:id/rollback`

Performs a non-destructive, transactionally safe, audited rollback of policy `:id` to a selected historical `PolicyVersion`, recompiles affected devices with a strictly increasing anti-replay `sequence`, and signs the resulting `VEYONIX-POLICY-ENVELOPE-V1` envelope(s) **before** committing the PostgreSQL transaction.

- **Authentication:** User JWT (`authenticate`)
- **Authorization:** `requirePermission('policies.manage')` + hierarchical `assertCanMutatePolicy` + `policyWriteRateLimit`
- **Headers:** Optional `Idempotency-Key: <8..128 chars>` (alternative to body `idempotencyKey`)

#### Request Body

```json
{
  "targetVersionNumber": 1,
  "targetVersionId": "0195f2c0-0000-7000-8000-000000000011",
  "reason": "Incident INC-4210: revert overly broad website blocklist",
  "idempotencyKey": "rb-inc-4210-policy-abc"
}
```

- At least one of `targetVersionNumber` (positive integer) or `targetVersionId` (UUID) is required. If both are provided, they MUST identify the same `PolicyVersion` row belonging to `:id`.
- `reason`: required non-empty trimmed string (`3..1000` chars).
- Forged/mismatched `organizationId` in body is explicitly rejected with `403 INSUFFICIENT_PERMISSIONS`.

#### Response (`200 OK` on idempotent replay, `201 Created` on new rollback)

```json
{
  "success": true,
  "data": {
    "rollbackId": "<uuid>",
    "idempotentReplay": false,
    "policyId": "<uuid>",
    "organizationId": "<uuid>",
    "previousVersionNumber": 3,
    "targetVersionNumber": 1,
    "targetVersionId": "<uuid>",
    "resultingVersionNumber": 4,
    "resultingVersionId": "<uuid>",
    "reason": "Incident INC-4210: revert overly broad website blocklist",
    "affectedDeviceCount": 2,
    "maxCompiledSequence": 4,
    "envelopeKeyId": "policy-signing-prod-v1",
    "signedEnvelopes": [
      {
        "deviceId": "<uuid>",
        "sequence": 4,
        "policyVersion": 1,
        "policyHash": "<64 hex>",
        "envelope": {
          "formatVersion": 1,
          "signingDomain": "VEYONIX-POLICY-ENVELOPE-V1",
          "...": "..."
        }
      }
    ],
    "createdAt": "2026-12-28T14:00:00.000Z"
  }
}
```

#### Error Conditions

| HTTP Status   | Error Code                                     | Condition                                                                                                          |
| ------------- | ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `401`         | `UNAUTHORIZED`                                 | Missing/invalid bearer JWT                                                                                         |
| `403`         | `INSUFFICIENT_PERMISSIONS`                     | Missing `policies.manage`, scoped admin outside policy scope, explicit `DENY`, or forged `organizationId`          |
| `404`         | `POLICY_NOT_FOUND`                             | Policy does not exist or belongs to another organization (RLS + org check)                                         |
| `404`         | `POLICY_VERSION_NOT_FOUND`                     | Target version number/ID does not exist for this policy                                                            |
| `400` / `422` | `VALIDATION_ERROR` / `INVALID_ROLLBACK_TARGET` | Missing/blank reason, missing target selector, or target version is not strictly older than current latest version |
| `409`         | `ROLLBACK_IDEMPOTENCY_CONFLICT`                | Same `idempotencyKey` reused with a different policy/target/reason                                                 |
| `503`         | `POLICY_SIGNING_UNAVAILABLE`                   | Signing key unavailable or revoked — transaction aborted with zero DB mutation                                     |

### 1.2 `GET /api/v1/policies/:id/rollbacks`

Returns the immutable rollback audit history (`policy_rollbacks`) for policy `:id` within the caller's organization (requires `policies.read` + `filterReadablePolicies`).

---

## 2. Trust Bundle & Key Lifecycle APIs (DEF-022)

### 2.1 Agent Distribution: `GET /api/v1/agent/trust-bundle`

- **Authentication:** Device Ed25519-backed JWT (`requireDeviceAuth`).
- **Behavior:** Returns the latest durable PostgreSQL `SignedTrustBundleRecord` for `device.organizationId` (Redis cache optional with org-scope guard; PG is authoritative). Supports `ETag` / `If-None-Match` (`"v<bundleVersion>:<payloadSha256>"`).
- **Fail-Closed:** Returns `404 TRUST_BUNDLE_NOT_FOUND` if no trust bundle has been published for the organization yet (never fabricates an unsigned bundle).

### 2.2 Admin Trust Management (Org-Level `policies.manage` Required)

Site/group-only scoped admins are rejected with `403` — trust root and policy signing key lifecycle changes require **organization-scoped** `policies.manage`.

| Method & Path                                    | Description                                                                            | Audit Action             |
| ------------------------------------------------ | -------------------------------------------------------------------------------------- | ------------------------ |
| `GET /api/v1/policies/trust/bundles/current`     | Current active signed trust bundle + public key inventory (zero private keys)          | —                        |
| `GET /api/v1/policies/trust/bundles`             | Versioned trust bundle history for caller's organization                               | —                        |
| `POST /api/v1/policies/trust/bundles`            | Publish a new monotonically versioned signed `VEYONIX-TRUST-BUNDLE-V1` bundle          | `TRUST_BUNDLE_PUBLISHED` |
| `POST /api/v1/policies/trust/keys/rotate`        | Register/activate/retire signing or next root public keys & publish next signed bundle | `TRUST_KEY_ROTATED`      |
| `POST /api/v1/policies/trust/keys/:keyId/revoke` | Revoke a policy signing key (or retiring root anchor) & publish next signed bundle     | `TRUST_KEY_REVOKED`      |

All mutating trust endpoints:

- Fail closed with `503 TRUST_BUNDLE_SIGNING_UNAVAILABLE` if the Trust Anchor signer is unavailable or revoked (zero DB changes).
- Serialize per-organization with `pg_advisory_xact_lock(hashtextextended('trust-bundle:' || orgId, 0))`.
- Sign the `VEYONIX-TRUST-BUNDLE-V1` envelope **inside** the transaction before commit and invalidate Redis cache **only after** PostgreSQL commits.
