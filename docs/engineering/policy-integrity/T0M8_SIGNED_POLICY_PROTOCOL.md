# Veyonix Signed Policy Delivery Protocol (`VEYONIX-POLICY-ENVELOPE-V1`)

- **Mission:** `VEYONIX-T0M.8`
- **Status:** Normative Protocol Specification (`formatVersion = 1`)
- **Signing Algorithm:** Ed25519 (RFC 8032)
- **Domain Separator:** `VEYONIX-POLICY-ENVELOPE-V1` (26 ASCII bytes)
- **Trust Domain Isolation:** Strictly separate from device authentication (`veyonix-auth-v1`) and agent release update manifests (`VEYONIX-UPDATE-MANIFEST-V1`).

---

## 1. Threat Model & Trust Boundaries

Prior to T0M.8, endpoint policy delivery relied exclusively on transport security (TLS + device JWT) and unsigned JSON payloads persisted in local storage. That left five exploitable trust-boundary gaps:

1. **Transport / Proxy / Cache Tampering:** A rogue TLS proxy, compromised CDN/API edge, or poisoned Redis cache entry could alter `modules` or inject an empty policy without endpoint cryptographic detection.
2. **Cross-Tenant / Audience Confusion:** Unsigned policy JSON did not cryptographically bind `organizationId` or `deviceId`, allowing policy substitution across organizations or devices if an upstream routing/cache defect occurred.
3. **Replay & Silent Downgrade:** An attacker capturing an older valid policy response could replay it later to weaken restrictions, and an endpoint had no monotonic sequence floor distinguishing malicious replay from authorized administrative rollback.
4. **Offline Boot Persistence Tampering:** Cached policy JSON restored at offline boot was validated only for loose JSON schema (`version`, `configuration`), never cryptographically authenticated.
5. **Silent Enforcement Loss on Failure:** A failed or invalid policy sync could be misreported as successful (`REFRESH_POLICY` C2 command) or leave ambiguous state.

`VEYONIX-POLICY-ENVELOPE-V1` enforces **end-to-end cryptographic authenticity, integrity, tenant/device audience binding, replay resistance, authorized rollback semantics, and authenticated offline boot restoration** between the backend policy signer and the Rust endpoint agent.

---

## 2. Wire Envelope Structure (`SignedPolicyEnvelope`)

Every policy delivered to an endpoint via `GET /api/v1/agent/policy` or `GET /api/v1/policies/device/current` MUST include an authenticated `envelope` object conforming strictly to `SignedPolicyEnvelope` (unknown fields and duplicate JSON keys are prohibited):

```json
{
  "formatVersion": 1,
  "signingDomain": "VEYONIX-POLICY-ENVELOPE-V1",
  "keyId": "policy-signing-prod-2026-q4",
  "payload": "<exact compact canonical UTF-8 JSON string of PolicyEnvelopePayload>",
  "signature": "<128 lowercase hex characters = 64-byte Ed25519 signature>"
}
```

### Field Rules

| Field           | Type          | Constraints                                                                                                                                                 |
| --------------- | ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `formatVersion` | `u32` integer | MUST equal `1`. Any other version is rejected fail-closed.                                                                                                  |
| `signingDomain` | `string`      | MUST equal `"VEYONIX-POLICY-ENVELOPE-V1"`.                                                                                                                  |
| `keyId`         | `string`      | `1..=128` ASCII characters matching `^[A-Za-z0-9._-]+$`. Must match a pinned, non-revoked policy-signing public key.                                        |
| `payload`       | `string`      | Exact compact UTF-8 canonical JSON string encoding `PolicyEnvelopePayload`. Authenticated **as raw UTF-8 bytes before JSON parsing** (verify-before-parse). |
| `signature`     | `string`      | Exact `128` lowercase hexadecimal characters encoding the `64`-byte Ed25519 signature.                                                                      |

---

## 3. Signed Payload Structure (`PolicyEnvelopePayload`)

After the Ed25519 signature over `envelope.payload` verifies, the verifier parses `envelope.payload` with duplicate-key rejection and `deny_unknown_fields`:

```json
{
  "compiledAt": "2026-12-28T10:00:00.000Z",
  "configuration": {
    "focus_mode": {
      "allow_weekends": true,
      "blocked_domains": ["example.invalid"],
      "blocked_executables": [],
      "end_time": "17:00",
      "start_time": "08:00"
    }
  },
  "deviceId": "0195f2c0-0000-7000-8000-000000000010",
  "envelopeId": "0195f2c0-0000-7000-8000-000000000099",
  "issuedAt": "2026-12-28T10:00:01.000Z",
  "organizationId": "0195f2c0-0000-7000-8000-000000000001",
  "policyHash": "<64 lowercase hex chars = sha256(canonicalJson(configuration))>",
  "policyId": "0195f2c0-0000-7000-8000-000000000050",
  "policyVersion": 6,
  "rollback": {
    "previousPolicyVersion": 8,
    "reason": "Administrative rollback due to false-positive rule",
    "targetPolicyVersion": 6
  },
  "scope": "DEVICE",
  "sequence": 9
}
```

### Field Semantics

| Field            | Type                           | Required                         | Security Purpose                                                                                                                                    |
| ---------------- | ------------------------------ | -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `envelopeId`     | `string`                       | Yes (`1..=128`, non-empty)       | Unique identifier for this signed envelope issuance.                                                                                                |
| `policyId`       | `string`                       | Yes (`1..=128`, non-empty)       | Compiled policy identifier (`compiled_policies.id` UUID or `"empty:<deviceId>"` for signed empty baseline).                                         |
| `policyVersion`  | `u64` integer                  | Yes                              | Effective policy version number. May decrease **only** with a valid signed `rollback` object and strictly newer `sequence`.                         |
| `sequence`       | `u64` integer                  | Yes                              | Strictly monotonic issuance counter for this endpoint's policy stream. Never decreases, even on authorized administrative rollback.                 |
| `organizationId` | `string`                       | Yes (`1..=128`, non-empty)       | Cryptographically binds the policy to a single tenant/organization. Must exactly match the endpoint's enrolled `organization_id`.                   |
| `scope`          | `"DEVICE"` \| `"ORGANIZATION"` | Yes                              | Explicit audience scope. Backend default for per-device compiled policies is `"DEVICE"`.                                                            |
| `deviceId`       | `string` (optional)            | Required iff `scope == "DEVICE"` | Must exactly match the endpoint's enrolled `device_id` when `scope == "DEVICE"`. MUST be omitted when `scope == "ORGANIZATION"`.                    |
| `policyHash`     | `string`                       | Yes (`64` lowercase hex)         | `SHA-256` hex digest of `canonicalJson(configuration)`. Verifies payload configuration integrity independently of outer JSON formatting.            |
| `configuration`  | JSON Object                    | Yes                              | Compiled policy configuration modules (`Record<string, unknown>`). Must be a JSON object.                                                           |
| `compiledAt`     | RFC 3339 string                | Yes                              | Timestamp when the effective policy configuration was compiled.                                                                                     |
| `issuedAt`       | RFC 3339 string                | Yes                              | Timestamp when the envelope was signed. Must be valid RFC 3339 and `>= compiledAt` (or within valid RFC 3339 bounds).                               |
| `rollback`       | Object (optional)              | Omitted unless rollback          | Explicit signed administrative rollback authorization: `{ "targetPolicyVersion": u64, "previousPolicyVersion"?: u64, "reason": non-empty string }`. |

---

## 4. Deterministic Cross-Language Signing Input

TypeScript (`apps/backend`) and Rust (`apps/agent`) construct **byte-for-byte identical signing messages** without relying on language-specific JSON serialization order during verification:

```text
SIGNING_MESSAGE =
    ASCII("VEYONIX-POLICY-ENVELOPE-V1")    [26 bytes]
 || uint32_be(formatVersion)               [ 4 bytes: 0x00 0x00 0x00 0x01]
 || uint32_be(byte_len(keyId_utf8))        [ 4 bytes]
 || keyId_utf8                             [ N bytes]
 || uint32_be(byte_len(payload_utf8))      [ 4 bytes]
 || payload_utf8                           [ M bytes: exact raw UTF-8 bytes of envelope.payload]
```

### Canonical JSON Rules (for `payload` generation and `policyHash`)

1. Objects serialize with keys sorted lexicographically by Unicode code point (`a < b ? -1 : a > b ? 1 : 0` in TypeScript; `BTreeMap` / `Ord` on `&str` in Rust), omitting keys whose value is `undefined` (TypeScript) or `None` (`skip_serializing_if = "Option::is_none"` in Rust).
2. Arrays preserve element order.
3. No extraneous whitespace around `,` or `:`.
4. Non-finite numbers (`NaN`, `Infinity`, `-Infinity`) are rejected.
5. `policyHash = lowercase_hex(SHA-256(UTF8(canonicalJson(configuration))))`.
6. Both TypeScript and Rust scan raw JSON with a strict RFC 8259 duplicate-key scanner (decoding `\uXXXX` escapes) before deserializing either the outer envelope or inner payload.

### Why This Prevents Cross-Language Drift & Verify-One-Parse-Another

- Because `envelope.payload` is transported as an **exact UTF-8 string** inside the outer JSON envelope, the Rust verifier hashes and verifies the exact byte slice signed by the TypeScript backend **prior to JSON parsing**.
- Changing any byte of `formatVersion`, `signingDomain`, `keyId`, `organizationId`, `deviceId`, `scope`, `policyId`, `policyVersion`, `sequence`, `policyHash`, `rollback`, `compiledAt`, `issuedAt`, or `configuration` invalidates the Ed25519 signature immediately.

---

## 5. Key Management, Trust Separation & Rotation

1. **Strict Trust-Domain Separation:**
   - Policy-signing keys are configured exclusively in `[policy]` (`trusted_keys`, `revoked_key_ids`) on the agent and `POLICY_SIGNING_*` environment variables on the backend.
   - Policy-signing keys MUST NEVER be reused as device identity keys (`DeviceIdentity`) or agent release-signing keys (`ReleaseSigningKey` / `ReleaseTrustStore`).
2. **Fail-Closed Defaults:**
   - **Agent:** Empty `trusted_keys`, invalid public key hex (must be exact 64 hex chars / 32 bytes), or invalid `keyId` causes every policy verification (live sync and offline boot) to fail closed.
   - **Backend:** If no active signing key is configured or the active key ID is listed in `POLICY_SIGNING_REVOKED_KEY_IDS`, `GET /api/v1/agent/policy` and `GET /api/v1/policies/device/current` return HTTP `503 Service Unavailable` (`POLICY_SIGNING_UNAVAILABLE`). The backend **never** falls back to unsigned policy delivery.
   - **Production Guard:** Test-only key IDs (`policy-signing-test-*`, `test-*`) and RFC 8032 test seeds are rejected in `NODE_ENV=production` and `NODE_ENV=staging`.
3. **Revocation Precedence:**
   - If a `keyId` appears in `revoked_key_ids`, verification MUST reject it with `RevokedSigningKey` even if its public key is still present in `trusted_keys`.
4. **Key Rotation Procedure:**
   1. Provision new Ed25519 keypair (`key-v2`) in KMS/HSM; distribute `key-v2` public key to agent `policy.trusted_keys` alongside `key-v1`.
   2. Switch backend active signing key to `key-v2`; newly delivered envelopes carry `keyId = "key-v2"` while existing cached `key-v1` envelopes continue to verify during transition.
   3. Once endpoints have synced under `key-v2` (or immediately in a compromise response), add `key-v1` to `policy.revoked_key_ids` (and backend `POLICY_SIGNING_REVOKED_KEY_IDS`) and remove `key-v1` from `trusted_keys`.

---

## 6. Replay Protection, Authorized Rollback & Offline Boot Semantics

The agent persists two authenticated records in encrypted local storage (`namespaces::POLICIES`):

1. `latest_policy_envelope` — the exact raw JSON string of the last verified `SignedPolicyEnvelope`.
2. `policy_replay_state` — `{ last_accepted_sequence, last_accepted_policy_version, last_envelope_id, last_policy_hash }`.

### Verification State Machine

| Mode                   | Condition                                                                               | Decision                                                                                                                                                                                                                                                                     |
| ---------------------- | --------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **LiveSync**           | No prior `policy_replay_state`                                                          | Accept if signature, audience, hash, schema, and (if present) `rollback` fields are valid.                                                                                                                                                                                   |
| **LiveSync**           | `sequence < last_accepted_sequence`                                                     | **REJECT (`ReplayDetected`)** — stale/replayed envelope.                                                                                                                                                                                                                     |
| **LiveSync**           | `sequence == last_accepted_sequence` and same `envelopeId` + `policyHash`               | **Accept as Idempotent (`UpToDate`)** — no mutation.                                                                                                                                                                                                                         |
| **LiveSync**           | `sequence == last_accepted_sequence` and different `envelopeId` or `policyHash`         | **REJECT (`ReplayDetected`)** — same-sequence equivocation.                                                                                                                                                                                                                  |
| **LiveSync**           | `sequence > last_accepted_sequence` and `policyVersion >= last_accepted_policy_version` | **ACCEPT** forward update (reject if malformed `rollback` attached with mismatched target).                                                                                                                                                                                  |
| **LiveSync**           | `sequence > last_accepted_sequence` and `policyVersion < last_accepted_policy_version`  | **ACCEPT IFF** `rollback` is present with `rollback.targetPolicyVersion == policyVersion`, non-empty trimmed `rollback.reason`, and (if `previousPolicyVersion` set) `previousPolicyVersion == last_accepted_policy_version`. Otherwise **REJECT (`UnauthorizedRollback`)**. |
| **OfflineBootRestore** | `policy_replay_state` present                                                           | Re-verify full Ed25519 signature, trust store, revocation, hash, audience, schema, **AND** require `sequence == last_accepted_sequence && envelopeId == last_envelope_id && policyHash == last_policy_hash`. Any tampering or downgrade **FAILS CLOSED**.                    |

### Failure Preservation Invariant

Whenever live synchronization or verification fails (invalid signature, network outage, backend `503`, replay, unauthorized rollback, revoked key, audience mismatch, invalid schema):

1. `PolicyStore` is **not** mutated.
2. `latest_policy_envelope` and `policy_replay_state` on disk are **not** overwritten.
3. Active OS enforcement rules are **not** cleared.
4. Previous `current_hash` is preserved.
5. A redacted `PolicySecurityEvent` (no raw signature bytes, no keys, no tokens) is logged and queued for telemetry.
6. Synchronization callers (including `REFRESH_POLICY` C2 commands) receive an honest failure status.
