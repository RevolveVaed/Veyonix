# 08 — Agent-Side Update Signature Verification & Adversarial Test Report (Workstream F)

**Module:** `apps/agent/crates/veyonix-agent/src/updater.rs` & `apps/agent/crates/crypto/src/identity.rs`  
**Verification Run:** `step-4856` (`cargo test --workspace --locked`, Exit Code `0`)

---

## 1. Eighteen-Step Fail-Closed Verification & Atomic Activation Chain (Phase F6)

Implemented in `verify_signed_manifest_envelope_json()` and `verify_and_apply_signed_envelope_update()`:

1. Reject duplicate JSON fields in outer envelope (`reject_duplicate_json_keys`, catches `\uXXXX` escapes).
2. Deserialize `SignedManifestEnvelope` with `#[serde(deny_unknown_fields)]` (rejects injected `roguePublicKey` or malformed envelopes).
3. Enforce `format_version == 1` (`UnsupportedFormatVersion` otherwise) and strict ASCII `keyId`.
4. Check `trust_store.revoked_key_ids.contains(&key_id)` FIRST → reject with `RevokedSigningKey` even if key remains in `trusted_keys`.
5. Fail closed if `trust_store.trusted_keys` is empty or `key_id` is absent → reject with `UntrustedSigningKey` (zero TOFU; never trusts keys from manifests).
6. Construct exact domain-separated length-prefixed signing message (`VEYONIX-UPDATE-MANIFEST-V1 || version || len(keyId) || keyId || len(payload) || payload`).
7. Verify Ed25519 signature via strict `verify_ed25519_hex` (enforcing 32-byte pubkey & 64-byte signature) BEFORE parsing `payload`.
8. Reject duplicate JSON keys inside authenticated `payload` bytes.
9. Deserialize `UpdateManifestPayload` with `deny_unknown_fields` from the authenticated bytes.
10. Assert byte-for-byte canonical match (`envelope.payload == payload.to_canonical_json()`) → rejects non-canonical whitespace/reordered keys.
11. Enforce `product == "veyonix-agent"`, `os == expected_os`, `arch == expected_arch`, `channel` in `["stable", "beta", "canary"]` AND `== expected_channel`.
12. Enforce HTTPS-only `artifactUrl` and 64-hex-char `artifactSha256`.
13. Enforce non-empty `allowed_publisher_thumbprints` and 40/64-hex-char `publisherThumbprint` allowlist match (when `require_authenticode_thumbprint` is enabled).
14. Parse RFC 3339 `releasedAt` and `expiresAt`; reject expired/stale manifests (`now_utc >= expires_at` → `ManifestExpired`).
15. Strict SemVer 2.0.0 parsing + anti-downgrade (`next > current`, reject equal-version replay, enforce `current >= min_supported_version`, reject path characters `/`, `\`, `..`, leading zeros).
16. Verify live SHA-256 of downloaded artifact bytes (`verify_artifact_checksum`) AND invoke Authenticode verifier callback.
17. Reject symlinks on staging, backup, journal, and active binary paths; write backup + `rollback-state.json` BEFORE swap.
18. Execute `post_swap_health_check`; automatically restore previous binary and mark journal `ROLLED_BACK` on any failure.

---

## 2. Cryptographic & Adversarial Regression Test Matrix (Phases F8 & F9 — All Passing)

| Test Function                                                                                     | Attack / Requirement Verified                                                                                                                                                             | Result             |
| ------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------ |
| `identity::tests::rfc8032_section_7_1_ed25519_test_vectors`                                       | RFC 8032 Section 7.1 Test Vector 1 & Test Vector 2 exact pubkey/signature + `Debug` redaction                                                                                             | **PASS**           |
| `updater::tests::envelope_valid_signature_verifies_and_applies_atomically`                        | Valid signed envelope → checksum → Authenticode hook → atomic swap → `COMMITTED`                                                                                                          | **PASS**           |
| `updater::tests::envelope_rejects_invalid_and_bitflipped_signature`                               | Bit-flipped Ed25519 signature rejected (`InvalidManifestSignature`)                                                                                                                       | **PASS**           |
| `updater::tests::envelope_rejects_modified_payload_and_modified_artifact`                         | Modified payload (`InvalidManifestSignature`) & tampered artifact (`ChecksumMismatch`, active binary untouched)                                                                           | **PASS**           |
| `updater::tests::envelope_rejects_unknown_wrong_revoked_and_substituted_key_id`                   | Unknown key, key-ID substitution even with same pubkey, wrong keypair, and revoked key precedence                                                                                         | **PASS**           |
| `updater::tests::envelope_rejects_duplicate_json_fields_unknown_fields_and_non_canonical_payload` | Outer Unicode-escaped dup key, signed inner dup key, pretty-printed non-canonical payload, unknown field injection, unsupported `formatVersion: 2`                                        | **PASS**           |
| `updater::tests::envelope_rejects_product_arch_channel_mismatch_expired_and_downgrade`            | Wrong product, wrong arch, wrong channel, expired manifest, equal-version replay, older SemVer downgrade                                                                                  | **PASS**           |
| `updater::tests::envelope_rolls_back_atomically_on_failed_post_swap_health_check`                 | Failed health check restores `KNOWN_GOOD_0_1_0` atomically                                                                                                                                | **PASS**           |
| `veyonix-release-signer::tests::cli_end_to_end_sign_and_verify_roundtrip_and_tamper_rejection`    | Full CLI `keygen-dev` → `sign` → `verify`, tampered MSI rejection, manifest/artifact digest mismatch rejection, Unix symlink key-file rejection                                           | **PASS**           |
| Existing `updater::tests` (`12` tests)                                                            | Legacy manifest tests, SemVer prerelease precedence, path-traversal version, symlink active/staging rejection, newline injection, empty publisher allowlist fail-closed, rollback journal | **PASS (`12/12`)** |

**Important Qualification Boundary:** All signing tests use ephemeral in-memory / temp test keys only. Production release-signing key custody and native Windows Authenticode verification (`EXT-05`) remain **`BLOCKED`**.
