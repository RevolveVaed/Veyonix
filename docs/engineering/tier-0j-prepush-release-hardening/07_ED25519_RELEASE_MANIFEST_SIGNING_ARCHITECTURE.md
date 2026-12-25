# 07 — Ed25519 Release-Manifest Signing Architecture (Workstream F)

**Finding Addressed:** `T0I-SIGN-001` (Decoupled Ed25519 Update-Manifest Signing & Verification)  
**Modified / Added Files:** `apps/agent/crates/crypto/src/identity.rs`, `apps/agent/crates/crypto/src/lib.rs`, `apps/agent/crates/veyonix-agent/Cargo.toml`, `apps/agent/crates/veyonix-agent/src/lib.rs`, `apps/agent/crates/veyonix-agent/src/updater.rs`, `apps/agent/crates/veyonix-agent/src/bin/veyonix-release-signer.rs`  
**Local Verification:** **`PASS` (`118` Rust tests, `0` failed, RFC 8032 vectors verified, live CLI smoke test passed)**

---

## 1. Separation of Cryptographic Trust Mechanisms (Phase F2)

| Trust Layer                         | Mechanism                                                           | What It Proves                                                                                                                            | Custody                                                                           |
| ----------------------------------- | ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| **1. Update Metadata Authenticity** | **Ed25519 `SignedManifestEnvelope` (`VEYONIX-UPDATE-MANIFEST-V1`)** | Release metadata, target version, channel, expiry, and expected artifact SHA-256 were authorized by a trusted Veyonix release-signing key | Offline / HSM `ReleaseSigningKey` (strictly separate from `DeviceIdentity`)       |
| **2. Artifact Integrity**           | **SHA-256 Digest (`artifactSha256`)**                               | Downloaded installer/binary bytes match the exact digest authenticated by the signed manifest                                             | Computed live by `veyonix-release-signer` and re-verified by agent before staging |
| **3. Windows Binary Trust**         | **Windows EV/OV Authenticode + RFC-3161 Timestamp**                 | Native Windows `.exe` & `.msi` carry a valid commercial CA chain matching pinned `allowedPublisherThumbprints`                            | Institutional EV/OV HSM (`EXT-05`, independent of Ed25519)                        |
| **4. Transport Confidentiality**    | **HTTPS (`https://` enforced)**                                     | Protects downloads in transit; explicitly **NOT** trusted as sole authenticity                                                            | Standard TLS                                                                      |

---

## 2. Formal Signed-Envelope Specification (`formatVersion = 1`) (Phase F3)

### 2.1 Outer JSON Envelope (`SignedManifestEnvelope`, `deny_unknown_fields`)

```json
{
  "formatVersion": 1,
  "keyId": "veyonix-release-2026-01",
  "payload": "{\"arch\":\"x86_64\",\"artifactSha256\":\"...\",\"artifactUrl\":\"https://...\",\"buildId\":\"...\",\"channel\":\"stable\",\"expiresAt\":\"...\",\"minSupportedVersion\":\"0.1.0\",\"os\":\"windows\",\"product\":\"veyonix-agent\",\"publisherThumbprint\":\"...\",\"releasedAt\":\"...\",\"version\":\"0.2.0\"}",
  "signature": "<128 lowercase hex characters (64-byte Ed25519 signature)>"
}
```

### 2.2 Unambiguous Domain-Separated Signing Input (`build_envelope_signing_message`)

```text
signing_message =
    b"VEYONIX-UPDATE-MANIFEST-V1"        (26 bytes, ASCII domain separator)
 || format_version.to_be_bytes()         (4 bytes, u32 big-endian = 0x00000001)
 || (key_id.len() as u32).to_be_bytes()  (4 bytes, u32 big-endian)
 || key_id.as_bytes()                    (UTF-8 ASCII identifier bytes)
 || (payload.len() as u32).to_be_bytes() (4 bytes, u32 big-endian)
 || payload.as_bytes()                   (exact compact canonical UTF-8 JSON bytes)
```

### 2.3 Canonical Payload Guarantee

- `UpdateManifestPayload::to_canonical_json()` serializes via `BTreeMap` in strict lexicographical key order with normalized lowercase hex digests (`artifactSha256`, `publisherThumbprint`) and compact JSON formatting (zero insignificant whitespace).
- Both outer envelope JSON and inner `payload` JSON are validated by `reject_duplicate_json_keys()` (RFC 8259 recursive scanner catching raw and `\uXXXX`-escaped duplicate keys) BEFORE deserialization.
- The agent verifies the Ed25519 signature over the exact `payload.as_bytes()` BEFORE parsing `payload`, and then asserts `envelope.payload == parsed.to_canonical_json()`, preventing verify-one-parse-another and non-canonical reserialization attacks.

---

## 3. Standalone Operator Signing Utility (`veyonix-release-signer`) (Phase F5)

- Built as a separate workspace binary (`apps/agent/crates/veyonix-agent/src/bin/veyonix-release-signer.rs`) sharing `veyonix_agent::updater` via `src/lib.rs`, keeping signing CLI code completely out of `veyonix-agent.exe`.
- Subcommands:
  - `sign --manifest <unsigned.json> --artifact <file> --key-file <path> --key-id <id> --output <signed.json>`: rejects symlink key files, never accepts raw private keys on CLI args, computes live artifact SHA-256 (failing closed if pre-filled digest mismatches), signs, immediately self-verifies via `verify_signed_manifest_envelope_json`, writes output, and prints an auditable JSON summary with zero private key bytes.
  - `verify --envelope <signed.json> --trusted-keys <store.json> --current-version <semver> ... [--artifact <file>]`: executes the exact agent verification pipeline.
  - `keygen-dev --output-key <path> --output-pub <path>`: generates non-production dev/test keys only (`0600` permissions on Unix, refuses to overwrite existing files, prints explicit non-production warning).
- **Live Binary Smoke Test (`step-4856`):** Executed `keygen-dev` → `sign` (`SIGNED_AND_SELF_VERIFIED`) → `verify` (`VERIFIED`) in an ephemeral `/tmp` directory with exit code `0`.
