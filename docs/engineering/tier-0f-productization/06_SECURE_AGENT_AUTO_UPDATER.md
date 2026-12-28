# 06 — Secure Agent Auto-Updater & Atomic Rollback Engine (`T0E-WIN-001`)

**Workstream:** D2 — Signed Auto-Update Verification & Recovery  
**Code & Failure-Injection Status:** **`PASS` (Implemented in Rust, 9 Failure-Injection & Verification Unit Tests Passing, Zero `Cargo.lock` Churn)**  
**Live Windows SCM Binary Swap Qualification:** **`BLOCKED` (Requires Native Windows 10/11 VM)**

---

## 1. Security Architecture ([updater.rs](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/crates/veyonix-agent/src/updater.rs))

The Veyonix endpoint updater enforces defense-in-depth cryptographic and version integrity checks **before** touching the active agent binary:

1. **Ed25519 Signed Manifest Verification:**
   - Every update manifest (`UpdateManifest`) is canonically serialized (`canonical_manifest_payload`) and verified against pinned trusted release public keys (`ed25519_dalek::VerifyingKey`) via `verify_manifest_signature`.
   - Unsigned, malformed, or tampered manifests fail closed immediately (`UpdateError::InvalidSignature`).
2. **Transport & Artifact Security:**
   - Download URLs **must** use `https://` (`http://`, `file://`, and empty URLs rejected fail-closed with `UpdateError::InsecureDownloadUrl`).
   - Publisher Authenticode certificate thumbprint (`expected_publisher_thumbprint`) is validated against pinned institutional thumbprints when configured (`UpdateError::UntrustedPublisher`).
3. **Strict SemVer Anti-Downgrade Protection:**
   - Parses semantic versions (`major.minor.patch`) strictly and rejects downgrades (`target <= current` → `UpdateError::DowngradeRejected`) as well as updates below `min_supported_version` (`UpdateError::BelowMinimumVersion`).
4. **SHA-256 Artifact Integrity:**
   - Computes artifact digest using exported `veyonix_crypto::sha256_hex` ([identity.rs](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/crates/crypto/src/identity.rs)) — preserving `--locked` Cargo reproducibility with zero dependency additions.
   - Any byte-level corruption or tampering rejects the staged payload (`UpdateError::ChecksumMismatch`) before installation.
5. **Atomic Staging, Backup & Automatic Rollback Journal:**
   - Writes staged payload to a dedicated staging directory, snapshots the active binary (`active.bak`) and persists a JSON `RollbackJournal` before swapping.
   - If post-swap health verification fails (or swap itself errors), `apply_staged_update_with_rollback` restores `active.bak` atomically and marks the journal `ROLLED_BACK`, preserving DPAPI credentials and SQLite WAL intact.

---

## 2. Verified Automated Test Coverage (`9` Dedicated Tests in `updater.rs`)

All 9 tests pass under `cargo test --workspace --locked` (`104 passed, 0 failed, 1 ignored`):

|   # | Test Case                                                        | Security Property Proven                                                                 |
| --: | ---------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
|   1 | `test_valid_signed_manifest_verifies`                            | Valid Ed25519 signature, HTTPS URL, newer SemVer, matching thumbprint accepted           |
|   2 | `test_tampered_manifest_rejected`                                | Modifying version/hash/URL after signing fails closed (`InvalidSignature`)               |
|   3 | `test_untrusted_signing_key_rejected`                            | Valid signature from an unknown Ed25519 keypair fails closed                             |
|   4 | `test_downgrade_rejected`                                        | Target version `<=` running version rejected (`DowngradeRejected`)                       |
|   5 | `test_below_min_supported_version_rejected`                      | Version below `min_supported_version` floor rejected                                     |
|   6 | `test_insecure_http_url_rejected`                                | Non-HTTPS download URL rejected (`InsecureDownloadUrl`)                                  |
|   7 | `test_untrusted_publisher_thumbprint_rejected`                   | Mismatched Authenticode publisher thumbprint rejected (`UntrustedPublisher`)             |
|   8 | `test_sha256_mismatch_aborts_before_swap`                        | Corrupted binary payload aborted before modifying active binary                          |
|   9 | `test_failed_post_swap_health_check_triggers_automatic_rollback` | Simulated failed post-upgrade health probe restores original active binary byte-for-byte |

---

## 3. Control Plane Integration & Residual Gate

- Backend exposes `GET /api/v1/agent/updates/check` (`AgentApiController.checkUpdates`) and allows `UPDATE_AGENT` (`PARTIALLY_SUPPORTED`) in [c2-capabilities.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/devices/domain/c2-capabilities.ts).
- **External Gate Still Required:** Executing an in-place signed MSI / executable upgrade under Windows Service Control Manager (`LocalSystem` Session 0) with live post-upgrade health check and forced crash-rollback on Windows 10/11 VM remains **`BLOCKED`** until native Windows VM testing is executed (see [Report 12](file:///home/vaed/Desktop/Veyonix/Veyonix-/docs/engineering/tier-0f-productization/12_EXTERNAL_GATE_AND_DEPLOYMENT_BLOCKER_REGISTER.md)).
