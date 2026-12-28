# Veyonix Signed Trust Bundle & Provisioning Protocol (`VEYONIX-TRUST-BUNDLE-V1`)

- **Mission:** `VEYONIX-T0M.9` (DEF-022 / DEF-024 / DEF-025)
- **Status:** Normative Protocol Specification (`formatVersion = 1`)
- **Signing Algorithm:** Ed25519 (RFC 8032)
- **Trust Bundle Domain Separator:** `VEYONIX-TRUST-BUNDLE-V1` (23 ASCII bytes)
- **Provisioning Artifact Type:** `VEYONIX-TRUST-PROVISIONING-V1`
- **Compatibility:** Strictly additive alongside `VEYONIX-POLICY-ENVELOPE-V1` (zero breaking changes to T0M.8 policy envelopes).

---

## 1. Signed Trust Bundle Wire Envelope (`SignedTrustBundleEnvelope`)

Distributed via `GET /api/v1/agent/trust-bundle` (device-authenticated) and managed via `/api/v1/policies/trust/*` (org-admin authenticated). Unknown fields and duplicate JSON keys are strictly prohibited.

```json
{
  "formatVersion": 1,
  "signingDomain": "VEYONIX-TRUST-BUNDLE-V1",
  "issuerKeyId": "trust-root-2026-v1",
  "payload": "<exact compact canonical UTF-8 JSON string of TrustBundlePayload>",
  "signature": "<128 lowercase hex characters = 64-byte Ed25519 signature>"
}
```

### Outer Envelope Rules

| Field           | Type          | Constraints                                                                                                                                                         |
| --------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `formatVersion` | `u32` integer | MUST equal `1`. Any other value is rejected fail-closed.                                                                                                            |
| `signingDomain` | `string`      | MUST equal `"VEYONIX-TRUST-BUNDLE-V1"`.                                                                                                                             |
| `issuerKeyId`   | `string`      | `1..=128` ASCII matching `^[A-Za-z0-9._-]+$`. MUST exist in the verifier's currently trusted, non-revoked **Trust Anchors** (never an ordinary policy signing key). |
| `payload`       | `string`      | Exact compact UTF-8 canonical JSON string of `TrustBundlePayload`. Verified **as raw UTF-8 bytes BEFORE JSON parsing**.                                             |
| `signature`     | `string`      | Exact `128` hexadecimal characters (64-byte Ed25519 signature).                                                                                                     |

---

## 2. Deterministic Length-Prefixed Signing Transcript

Identical byte-for-byte in TypeScript (`TrustBundleCrypto.ts`) and Rust (`veyonix_policy::trust_bundle`):

```text
SIGNING_MESSAGE =
    ASCII("VEYONIX-TRUST-BUNDLE-V1")       [23 bytes]
 || uint32_be(formatVersion)               [ 4 bytes: 0x00 0x00 0x00 0x01]
 || uint32_be(byte_len(issuerKeyId_utf8))  [ 4 bytes]
 || issuerKeyId_utf8                       [ N bytes]
 || uint32_be(byte_len(payload_utf8))      [ 4 bytes]
 || payload_utf8                           [ M bytes: exact raw UTF-8 bytes of envelope.payload]
```

Canonical JSON serialization follows the exact T0M.8 codepoint-sorted compact JSON rules (`canonicalJsonStringify` / `canonical_json_string`).

---

## 3. Authenticated Payload (`TrustBundlePayload`)

Parsed **only after** the Ed25519 signature over `envelope.payload` verifies, with strict RFC 8259 duplicate-key rejection and `deny_unknown_fields`:

```json
{
  "bundleId": "0195f2c0-0000-7000-8000-000000000100",
  "bundleVersion": 2,
  "expiresAt": "2027-03-28T12:00:00.000Z",
  "issuedAt": "2026-12-28T12:00:00.000Z",
  "organizationId": "0195f2c0-0000-7000-8000-000000000001",
  "policySigningKeys": [
    {
      "keyId": "policy-signing-2026-v1",
      "notAfter": "2027-06-28T00:00:00.000Z",
      "notBefore": "2026-12-28T00:00:00.000Z",
      "publicKeyHex": "<64 lowercase hex>",
      "status": "ACTIVE"
    }
  ],
  "revokedPolicyKeyIds": ["policy-signing-2025-v0"],
  "revokedRootKeyIds": [],
  "rootAnchors": [
    {
      "keyId": "trust-root-2026-v1",
      "publicKeyHex": "<64 lowercase hex>",
      "status": "ACTIVE"
    }
  ],
  "scope": "ORGANIZATION"
}
```

### Field Rules

| Field                 | Type                           | Required                               | Security Purpose                                                                                        |
| --------------------- | ------------------------------ | -------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `bundleId`            | `string` (`1..=128`)           | Yes                                    | Unique issuance ID for idempotency and equivocation detection.                                          |
| `bundleVersion`       | `u64` (`>= 1`)                 | Yes                                    | Strictly monotonic trust-bundle version. Never decrements.                                              |
| `scope`               | `"ORGANIZATION"` \| `"GLOBAL"` | Yes                                    | Audience scope. Backend per-org bundles use `"ORGANIZATION"`.                                           |
| `organizationId`      | `string` (`1..=128`)           | Required iff `scope == "ORGANIZATION"` | Must match endpoint's enrolled `organizationId`; prohibited when `scope == "GLOBAL"`.                   |
| `issuedAt`            | RFC 3339 string                | Yes                                    | Bundle signing timestamp.                                                                               |
| `expiresAt`           | RFC 3339 string                | Optional                               | Freshness boundary for live sync (`> issuedAt`); offline boot restore preserves LKG with stale warning. |
| `rootAnchors`         | `TrustRootAnchorEntry[]`       | Yes (non-empty)                        | Root anchors authorized going forward. Must contain at least one `ACTIVE` non-revoked anchor.           |
| `revokedRootKeyIds`   | `string[]`                     | Yes                                    | Revoked root anchor key IDs. Takes strict precedence over `rootAnchors`.                                |
| `policySigningKeys`   | `TrustPolicySigningKeyEntry[]` | Yes                                    | Operational Ed25519 keys authorized to sign `VEYONIX-POLICY-ENVELOPE-V1`.                               |
| `revokedPolicyKeyIds` | `string[]`                     | Yes                                    | Revoked policy signing key IDs. Takes strict precedence over `policySigningKeys`.                       |

### Key Entry Rules (`TrustRootAnchorEntry` / `TrustPolicySigningKeyEntry`)

- `keyId`: `1..=128` chars matching `^[A-Za-z0-9._-]+$`. Duplicate `keyId` values within an array are rejected.
- `publicKeyHex`: exact `64` hex characters (32-byte Ed25519 public key).
- `status`: `"ACTIVE" | "NEXT" | "RETIRED" | "REVOKED"`.
- **Role separation:** No `keyId` and no `publicKeyHex` may appear in BOTH `rootAnchors` and `policySigningKeys`.
- `notBefore` / `notAfter` (optional RFC 3339): if both set, `notAfter > notBefore`.
- For `status == "REVOKED"`, `keyId` is automatically treated as revoked even if omitted from `revoked*KeyIds`.

---

## 4. Ten-Step Fail-Closed Verification Pipeline

1. **Duplicate-Key Scan & Outer Decode:** Reject duplicate JSON keys at any depth; decode outer `SignedTrustBundleEnvelope` with `deny_unknown_fields`.
2. **Version & Domain Check:** Require `formatVersion == 1` and `signingDomain == "VEYONIX-TRUST-BUNDLE-V1"`.
3. **Trust Anchor Resolution:** Require non-empty `current_trust_state.trust_anchors`; reject if `issuerKeyId` is in `current_trust_state.revoked_root_key_ids` (`RevokedTrustAnchor`) or absent from `current_trust_state.trust_anchors` (`UntrustedTrustAnchor`).
4. **Signature Format & Ed25519 Verification (Verify-Before-Parse):** Verify exact 128-hex signature over `build_trust_bundle_signing_message(1, issuerKeyId, raw_payload_utf8)` BEFORE parsing `payload`.
5. **Inner Duplicate-Key Scan & Strict Schema Decode:** Scan `envelope.payload` for duplicate keys and parse `TrustBundlePayload` with `deny_unknown_fields`.
6. **Semantic & Separation Validation:** Validate `bundleVersion >= 1`, timestamps, no duplicate key IDs, valid 64-hex keys, strict disjointness between root anchors and policy signing keys, and **at least one active non-revoked root anchor** remaining.
7. **Audience Binding:** If `scope == "ORGANIZATION"`, require `payload.organizationId == expectedOrganizationId`. If `scope == "GLOBAL"`, require `payload.organizationId == None`.
8. **Monotonic Anti-Rollback (Clock-Independent):**
   - `LiveSync`: reject `bundleVersion < current_version` (`BundleRollbackDetected`); if `bundleVersion == current_version`, allow idempotent no-op ONLY if `bundleId` and `sha256(payload)` match, else reject (`BundleEquivocation`).
   - `OfflineBootRestore`: require `bundleVersion == current_version`, `bundleId == current_bundle_id`, and `sha256(payload) == current_bundle_sha256`.
9. **Clock & Expiry Evaluation (DEF-024):**
   - Detect suspected host clock rollback (`now < highest_observed_issued_at - skew` or pre-2025 clock).
   - `LiveSync`: reject `issuedAt > now + skew` or (`expiresAt` present and `now - skew > expiresAt`).
   - `OfflineBootRestore`: allow stale-but-authentic cached bundle past `expiresAt`, setting `stale_offline_grace = true` for redacted warning telemetry.
10. **Atomic Trust-State Transition:** Compute the complete next `TrustAnchorState` and derived `PolicyTrustStore` (only `ACTIVE`/`NEXT` non-revoked policy signing keys whose window matches or is valid for verification; all `REVOKED` & `revokedPolicyKeyIds` unioned into `revoked_key_ids`), then persist atomically to encrypted storage and flush before mutating in-memory verifier state.

---

## 5. First-Boot Provisioning Artifact (`VEYONIX-TRUST-PROVISIONING-V1`, DEF-025)

```json
{
  "artifactType": "VEYONIX-TRUST-PROVISIONING-V1",
  "createdAt": "2026-12-28T12:00:00.000Z",
  "formatVersion": 1,
  "initialTrustBundle": null,
  "organizationId": "0195f2c0-0000-7000-8000-000000000001",
  "provisioningId": "prov-2026-q4-001",
  "provisioningVersion": 1,
  "trustAnchors": {
    "trust-root-2026-v1": "<64 lowercase hex Ed25519 public key>"
  }
}
```

- Must NEVER contain private keys or PEM headers (explicitly rejected if detected).
- `trustAnchors` must contain at least one valid `(keyId, 64-char hex)` entry.
- If `initialTrustBundle` is present, it is cryptographically verified against `trustAnchors` using the full 10-step pipeline BEFORE provisioning succeeds.
- Cannot overwrite an already-provisioned `TrustAnchorState` with different anchors without explicit local-admin out-of-band recovery (`confirm_root_reset = true` + non-empty `reason`).
