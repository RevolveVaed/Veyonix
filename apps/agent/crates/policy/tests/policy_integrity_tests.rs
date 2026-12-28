//! Comprehensive Security, Replay/Rollback, Key Rotation & Cross-Language Compatibility
//! Test Suite for `VEYONIX-POLICY-ENVELOPE-V1` (Mission `VEYONIX-T0M.8`).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use veyonix_policy::{
    build_policy_signing_message, canonical_json_string, compute_policy_configuration_hash,
    verify_signed_policy_envelope_json, PolicyAudience, PolicyEnvelopePayload, PolicyError,
    PolicyReplayState, PolicyRollbackAuthorization, PolicyScope, PolicyStore, PolicySyncOutcome,
    PolicySyncer, PolicyTrustStore, SignedPolicyEnvelope, VerificationMode,
    POLICY_ENVELOPE_DOMAIN_V1_STR, POLICY_ENVELOPE_FORMAT_V1,
};

// RFC 8032 Section 7.1 TEST SEEDS ONLY — NEVER USE IN PRODUCTION
const TEST_SEED_V1: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const TEST_SEED_V2: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
const TEST_SEED_REVOKED: &str = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";

const ORG_ID: &str = "0195f2c0-0000-7000-8000-000000000001";
const OTHER_ORG_ID: &str = "0195f2c0-0000-7000-8000-000000000099";
const DEV_ID: &str = "0195f2c0-0000-7000-8000-000000000010";
const OTHER_DEV_ID: &str = "0195f2c0-0000-7000-8000-000000000020";

fn kp_from_seed(seed_hex: &str) -> (Ed25519KeyPair, String) {
    let seed = hex::decode(seed_hex).expect("hex seed");
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).expect("ed25519 seed");
    let pub_hex = hex::encode(kp.public_key().as_ref());
    (kp, pub_hex)
}

fn default_trust_store() -> PolicyTrustStore {
    let (_, pub1) = kp_from_seed(TEST_SEED_V1);
    let (_, pub2) = kp_from_seed(TEST_SEED_V2);
    let (_, pub_rev) = kp_from_seed(TEST_SEED_REVOKED);

    let mut trusted = HashMap::new();
    trusted.insert("policy-signing-test-v1".to_string(), pub1);
    trusted.insert("policy-signing-test-v2".to_string(), pub2);
    // Intentionally present in trusted_keys AND revoked_key_ids to prove revocation wins
    trusted.insert("policy-signing-test-revoked".to_string(), pub_rev);

    let mut revoked = HashSet::new();
    revoked.insert("policy-signing-test-revoked".to_string());

    PolicyTrustStore::new(trusted, revoked)
}

#[allow(clippy::too_many_arguments)]
fn sign_envelope(
    seed_hex: &str,
    key_id: &str,
    envelope_id: &str,
    policy_version: u64,
    sequence: u64,
    organization_id: &str,
    scope: PolicyScope,
    device_id: Option<&str>,
    configuration: Value,
    rollback: Option<PolicyRollbackAuthorization>,
) -> String {
    let (kp, _) = kp_from_seed(seed_hex);
    let policy_hash = compute_policy_configuration_hash(&configuration).expect("hash config");
    let payload_obj = PolicyEnvelopePayload {
        envelope_id: envelope_id.to_string(),
        policy_id: "0195f2c0-0000-7000-8000-000000002001".to_string(),
        policy_version,
        sequence,
        organization_id: organization_id.to_string(),
        scope,
        device_id: device_id.map(|s| s.to_string()),
        policy_hash,
        configuration,
        compiled_at: "2026-12-28T10:00:00.000Z".to_string(),
        issued_at: "2026-12-28T10:00:01.000Z".to_string(),
        rollback,
    };
    let payload_str =
        canonical_json_string(&serde_json::to_value(&payload_obj).unwrap()).expect("canonical");
    let msg =
        build_policy_signing_message(POLICY_ENVELOPE_FORMAT_V1, key_id, payload_str.as_bytes())
            .expect("signing msg");
    let sig_hex = hex::encode(kp.sign(&msg).as_ref());

    serde_json::to_string(&SignedPolicyEnvelope {
        format_version: POLICY_ENVELOPE_FORMAT_V1,
        signing_domain: POLICY_ENVELOPE_DOMAIN_V1_STR.to_string(),
        key_id: key_id.to_string(),
        payload: payload_str,
        signature: sig_hex,
    })
    .unwrap()
}

fn audience() -> PolicyAudience<'static> {
    PolicyAudience {
        expected_organization_id: ORG_ID,
        expected_device_id: DEV_ID,
    }
}

// ─── Phase 8: Shared Cross-Language Deterministic Test Vectors ────────────────

#[test]
fn shared_cross_language_test_vectors_match_typescript_byte_for_byte() {
    let vectors_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../docs/engineering/policy-integrity/test-vectors/policy-envelope-v1.vectors.json");
    let raw = std::fs::read_to_string(&vectors_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", vectors_path.display()));
    let doc: Value = serde_json::from_str(&raw).expect("valid vector JSON");

    assert_eq!(doc["protocolVersion"].as_u64(), Some(1));
    assert_eq!(
        doc["signingDomain"].as_str(),
        Some(POLICY_ENVELOPE_DOMAIN_V1_STR)
    );

    let expected_org = doc["audience"]["organizationId"].as_str().unwrap();
    let expected_dev = doc["audience"]["deviceId"].as_str().unwrap();
    let aud = PolicyAudience {
        expected_organization_id: expected_org,
        expected_device_id: expected_dev,
    };

    // Build trust store strictly from shared vector file
    let mut trusted = HashMap::new();
    let mut revoked = HashSet::new();
    for (kid, meta) in doc["testKeys"].as_object().unwrap() {
        let seed_hex = meta["rfc8032TestSeedHex"].as_str().unwrap();
        let expected_pub = meta["publicKeyHex"].as_str().unwrap();
        let (_, derived_pub) = kp_from_seed(seed_hex);
        assert_eq!(
            derived_pub, expected_pub,
            "Ed25519 public key derivation mismatch for {kid}"
        );
        trusted.insert(kid.clone(), expected_pub.to_string());
        if meta["revoked"].as_bool().unwrap_or(false) {
            revoked.insert(kid.clone());
        }
    }
    let trust_store = PolicyTrustStore::new(trusted, revoked);

    // Sequentially verify ALL 4 valid vectors (forward -> org -> authorized rollback -> key rotation)
    let mut replay_state: Option<PolicyReplayState> = None;
    let mut store = PolicyStore::new();

    for vec_entry in doc["validVectors"].as_array().unwrap() {
        let name = vec_entry["name"].as_str().unwrap();
        let expected_policy_hash = vec_entry["expectedPolicyHash"].as_str().unwrap();
        let expected_signing_hex = vec_entry["expectedSigningMessageHex"].as_str().unwrap();
        let env_val = &vec_entry["envelope"];
        let env_json = serde_json::to_string(env_val).unwrap();

        let key_id = env_val["keyId"].as_str().unwrap();
        let payload_str = env_val["payload"].as_str().unwrap();
        let expected_sig = env_val["signature"].as_str().unwrap();

        // 1. Exact signing message bytes match TypeScript bit-for-bit
        let signing_msg = build_policy_signing_message(1, key_id, payload_str.as_bytes()).unwrap();
        assert_eq!(
            hex::encode(&signing_msg),
            expected_signing_hex,
            "signing bytes mismatch for vector {name}"
        );

        // 2. Re-signing with RFC 8032 seed in Rust (`ring`) matches Node.js (`node:crypto`) bit-for-bit
        let seed_hex = doc["testKeys"][key_id]["rfc8032TestSeedHex"]
            .as_str()
            .unwrap();
        let (kp, _) = kp_from_seed(seed_hex);
        let rust_sig = hex::encode(kp.sign(&signing_msg).as_ref());
        assert_eq!(
            rust_sig, expected_sig,
            "Ed25519 signature mismatch between Node.js and Rust for vector {name}"
        );

        // 3. Full envelope verifier accepts vector and preserves state machine transitions
        let verified = verify_signed_policy_envelope_json(
            &env_json,
            &trust_store,
            &aud,
            replay_state.as_ref(),
            VerificationMode::LiveSync,
        )
        .unwrap_or_else(|e| panic!("vector {name} failed verification: {e}"));

        assert_eq!(verified.payload.policy_hash, expected_policy_hash);
        let (_, compiled_hash) = store
            .load_verified_envelope(&verified, env_json.clone())
            .expect("load verified envelope");
        assert_eq!(compiled_hash, expected_policy_hash);

        if name == "authorized_admin_rollback_v1_seq3" {
            assert!(verified.is_authorized_rollback);
            assert_eq!(verified.payload.policy_version, 1);
            assert_eq!(verified.payload.sequence, 3);
        }

        // 4. Re-verify same envelope in OfflineBootRestore mode against new replay state
        let next_state = verified.next_replay_state();
        let boot_verified = verify_signed_policy_envelope_json(
            &env_json,
            &trust_store,
            &aud,
            Some(&next_state),
            VerificationMode::OfflineBootRestore,
        )
        .unwrap_or_else(|e| panic!("vector {name} failed offline boot restore: {e}"));
        assert_eq!(boot_verified.payload.policy_hash, expected_policy_hash);

        replay_state = Some(next_state);
    }

    // 5. Shared revoked-key vector MUST be rejected
    let revoked_env_json = serde_json::to_string(&doc["revokedKeyVector"]["envelope"]).unwrap();
    let rev_err = verify_signed_policy_envelope_json(
        &revoked_env_json,
        &trust_store,
        &aud,
        replay_state.as_ref(),
        VerificationMode::LiveSync,
    )
    .expect_err("revoked key vector must be rejected");
    assert!(matches!(rev_err, PolicyError::RevokedSigningKey(_)));
}

// ─── Phase 7: Required Negative Security Tests ────────────────────────────────

#[test]
fn rejects_invalid_signature_and_modified_payload() {
    let ts = default_trust_store();
    let env_json = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-1",
        1,
        1,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "website_filter": { "blocked_domains": ["bad.example"] } }),
        None,
    );

    // Invalid signature (flip first hex char)
    let mut env: SignedPolicyEnvelope = serde_json::from_str(&env_json).unwrap();
    let flipped = if env.signature.starts_with('0') {
        format!("1{}", &env.signature[1..])
    } else {
        format!("0{}", &env.signature[1..])
    };
    env.signature = flipped;
    let bad_sig_err = verify_signed_policy_envelope_json(
        &serde_json::to_string(&env).unwrap(),
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(bad_sig_err, PolicyError::InvalidSignature));

    // Modified payload
    let tampered = env_json.replace("bad.example", "good.example");
    let tampered_err = verify_signed_policy_envelope_json(
        &tampered,
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(tampered_err, PolicyError::InvalidSignature));
}

#[test]
fn rejects_modified_organization_id_and_device_audience() {
    let ts = default_trust_store();

    // Valid signature signed for ANOTHER organization -> AudienceMismatch
    let other_org_env = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-other-org",
        1,
        1,
        OTHER_ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "a": 1 }),
        None,
    );
    let org_err = verify_signed_policy_envelope_json(
        &other_org_env,
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(org_err, PolicyError::AudienceMismatch(_)));

    // Valid signature signed for ANOTHER device -> AudienceMismatch
    let other_dev_env = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-other-dev",
        1,
        1,
        ORG_ID,
        PolicyScope::Device,
        Some(OTHER_DEV_ID),
        json!({ "a": 1 }),
        None,
    );
    let dev_err = verify_signed_policy_envelope_json(
        &other_dev_env,
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(dev_err, PolicyError::AudienceMismatch(_)));
}

#[test]
fn rejects_unknown_key_revoked_key_and_empty_trust_store() {
    let ts = default_trust_store();

    // Unknown key ID
    let unknown_env = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-unknown-v99",
        "env-unk",
        1,
        1,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "a": 1 }),
        None,
    );
    let unk_err = verify_signed_policy_envelope_json(
        &unknown_env,
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(unk_err, PolicyError::UntrustedSigningKey(_)));

    // Revoked key ID (even though still present in trusted_keys)
    let revoked_env = sign_envelope(
        TEST_SEED_REVOKED,
        "policy-signing-test-revoked",
        "env-rev",
        1,
        1,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "a": 1 }),
        None,
    );
    let rev_err = verify_signed_policy_envelope_json(
        &revoked_env,
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(rev_err, PolicyError::RevokedSigningKey(_)));

    // Empty trust store fails CLOSED
    let valid_env = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-empty-ts",
        1,
        1,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "a": 1 }),
        None,
    );
    let empty_err = verify_signed_policy_envelope_json(
        &valid_env,
        &PolicyTrustStore::default(),
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(empty_err, PolicyError::TrustStoreUnavailable(_)));
}

#[test]
fn rejects_malformed_signature_unsupported_version_bad_domain_and_invalid_schema() {
    let ts = default_trust_store();
    let valid_env_json = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-base",
        1,
        1,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "a": 1 }),
        None,
    );

    // Malformed signature (too short / non-hex)
    let mut env: SignedPolicyEnvelope = serde_json::from_str(&valid_env_json).unwrap();
    env.signature = "not-a-valid-hex-signature".to_string();
    let mal_err = verify_signed_policy_envelope_json(
        &serde_json::to_string(&env).unwrap(),
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(mal_err, PolicyError::MalformedSignature(_)));

    // Unsupported envelope formatVersion
    let mut env_v2: SignedPolicyEnvelope = serde_json::from_str(&valid_env_json).unwrap();
    env_v2.format_version = 2;
    let ver_err = verify_signed_policy_envelope_json(
        &serde_json::to_string(&env_v2).unwrap(),
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(
        ver_err,
        PolicyError::UnsupportedEnvelopeVersion(2)
    ));

    // Wrong signing domain (e.g. attempting to cross-use release manifest domain)
    let mut env_dom: SignedPolicyEnvelope = serde_json::from_str(&valid_env_json).unwrap();
    env_dom.signing_domain = "VEYONIX-UPDATE-MANIFEST-V1".to_string();
    let dom_err = verify_signed_policy_envelope_json(
        &serde_json::to_string(&env_dom).unwrap(),
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(dom_err, PolicyError::InvalidSigningDomain(_)));

    // Signed invalid payload schema (configuration is array instead of object)
    let (kp, _) = kp_from_seed(TEST_SEED_V1);
    let bad_payload = json!({
        "compiledAt": "2026-12-28T10:00:00.000Z",
        "configuration": ["not", "an", "object"],
        "deviceId": DEV_ID,
        "envelopeId": "env-bad-schema",
        "issuedAt": "2026-12-28T10:00:01.000Z",
        "organizationId": ORG_ID,
        "policyHash": "0".repeat(64),
        "policyId": "pol-1",
        "policyVersion": 1,
        "scope": "DEVICE",
        "sequence": 1
    });
    let bad_payload_str = canonical_json_string(&bad_payload).unwrap();
    let msg = build_policy_signing_message(1, "policy-signing-test-v1", bad_payload_str.as_bytes())
        .unwrap();
    let bad_schema_env = serde_json::to_string(&SignedPolicyEnvelope {
        format_version: 1,
        signing_domain: POLICY_ENVELOPE_DOMAIN_V1_STR.to_string(),
        key_id: "policy-signing-test-v1".to_string(),
        payload: bad_payload_str,
        signature: hex::encode(kp.sign(&msg).as_ref()),
    })
    .unwrap();
    let schema_err = verify_signed_policy_envelope_json(
        &bad_schema_env,
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(schema_err, PolicyError::InvalidSchema(_)));

    // Duplicate JSON keys rejected before parsing
    let dup_json = format!(
        r#"{{"formatVersion":1,"formatVersion":1,"signingDomain":"{}","keyId":"policy-signing-test-v1","payload":"{{}}","signature":"{}"}}"#,
        POLICY_ENVELOPE_DOMAIN_V1_STR,
        "a".repeat(128)
    );
    let dup_err = verify_signed_policy_envelope_json(
        &dup_json,
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(dup_err, PolicyError::DuplicateJsonField(_)));
}

#[test]
fn replay_unauthorized_rollback_and_authorized_rollback_semantics() {
    let ts = default_trust_store();
    let mut store = PolicyStore::new();

    // 1. Apply valid v5 at seq 5
    let env_v5 = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-v5",
        5,
        5,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "website_filter": { "blocked_domains": ["strict.example"] } }),
        None,
    );
    let ver_v5 = verify_signed_policy_envelope_json(
        &env_v5,
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap();
    let (_, hash_v5) = store
        .load_verified_envelope(&ver_v5, env_v5.clone())
        .unwrap();
    let state_v5 = ver_v5.next_replay_state();

    // 2. Replay of older valid signed envelope (seq 2 < 5) -> REJECTED without mutating store
    let old_v2 = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-v2",
        2,
        2,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "website_filter": { "blocked_domains": [] } }),
        None,
    );
    let replay_err = verify_signed_policy_envelope_json(
        &old_v2,
        &ts,
        &audience(),
        Some(&state_v5),
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(replay_err, PolicyError::ReplayDetected(_)));
    assert_eq!(store.current_hash(), Some(hash_v5.as_str()));

    // 3. Unauthorized rollback (newer seq 6, lower policyVersion 2, NO signed rollback object) -> REJECTED
    let unauth_rb = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-unauth-rb",
        2,
        6,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "website_filter": { "blocked_domains": [] } }),
        None,
    );
    let unauth_err = verify_signed_policy_envelope_json(
        &unauth_rb,
        &ts,
        &audience(),
        Some(&state_v5),
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(unauth_err, PolicyError::UnauthorizedRollback(_)));
    assert_eq!(store.current_hash(), Some(hash_v5.as_str()));

    // 4. Authorized administrative rollback (seq 6 > 5, policyVersion 2, signed rollback auth) -> ACCEPTED
    let auth_rb = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-auth-rb",
        2,
        6,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "website_filter": { "blocked_domains": ["recovered.example"] } }),
        Some(PolicyRollbackAuthorization {
            target_policy_version: 2,
            previous_policy_version: Some(5),
            reason: "Emergency rollback requested by IT administrator".to_string(),
        }),
    );
    let ver_rb = verify_signed_policy_envelope_json(
        &auth_rb,
        &ts,
        &audience(),
        Some(&state_v5),
        VerificationMode::LiveSync,
    )
    .unwrap();
    assert!(ver_rb.is_authorized_rollback);
    let (pol_rb, hash_rb) = store
        .load_verified_envelope(&ver_rb, auth_rb.clone())
        .unwrap();
    assert_eq!(pol_rb.version, 2);
    assert_eq!(store.current_hash(), Some(hash_rb.as_str()));
    let state_rb = ver_rb.next_replay_state();

    // 5. Replaying superseded v5 (seq 5 < 6) AFTER rollback -> REJECTED!
    let post_rb_replay = verify_signed_policy_envelope_json(
        &env_v5,
        &ts,
        &audience(),
        Some(&state_rb),
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(post_rb_replay, PolicyError::ReplayDetected(_)));

    // 6. Offline boot restore downgrade (substituting old env_v5 against persisted state_rb) -> REJECTED!
    let boot_downgrade = verify_signed_policy_envelope_json(
        &env_v5,
        &ts,
        &audience(),
        Some(&state_rb),
        VerificationMode::OfflineBootRestore,
    )
    .unwrap_err();
    assert!(matches!(boot_downgrade, PolicyError::ReplayDetected(_)));
}

#[test]
fn key_rotation_from_old_trusted_key_to_new_key_and_revocation() {
    let (_, pub1) = kp_from_seed(TEST_SEED_V1);
    let (_, pub2) = kp_from_seed(TEST_SEED_V2);

    // Phase A: Trust store pinned only to key-v1
    let mut ts = PolicyTrustStore::default();
    ts.pin_key("policy-signing-test-v1", pub1).unwrap();

    let env1 = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-rot-1",
        1,
        1,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "stage": 1 }),
        None,
    );
    let ver1 = verify_signed_policy_envelope_json(
        &env1,
        &ts,
        &audience(),
        None,
        VerificationMode::LiveSync,
    )
    .unwrap();
    let state1 = ver1.next_replay_state();

    // Phase B: Rotate by pinning key-v2 alongside key-v1; accept envelope signed by key-v2
    ts.pin_key("policy-signing-test-v2", pub2).unwrap();
    let env2 = sign_envelope(
        TEST_SEED_V2,
        "policy-signing-test-v2",
        "env-rot-2",
        2,
        2,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "stage": 2 }),
        None,
    );
    let ver2 = verify_signed_policy_envelope_json(
        &env2,
        &ts,
        &audience(),
        Some(&state1),
        VerificationMode::LiveSync,
    )
    .unwrap();
    assert_eq!(ver2.key_id, "policy-signing-test-v2");
    let state2 = ver2.next_replay_state();

    // Phase C: Revoke old key-v1; new envelopes signed by key-v1 MUST fail closed
    ts.revoke_key("policy-signing-test-v1");
    let env3_old_key = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-rot-3-old",
        3,
        3,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "stage": 3 }),
        None,
    );
    let err = verify_signed_policy_envelope_json(
        &env3_old_key,
        &ts,
        &audience(),
        Some(&state2),
        VerificationMode::LiveSync,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::RevokedSigningKey(_)));
}

#[tokio::test]
async fn policy_syncer_rejects_unsigned_and_http_503_while_preserving_lkg() {
    let ts = default_trust_store();
    let valid_env = sign_envelope(
        TEST_SEED_V1,
        "policy-signing-test-v1",
        "env-http-1",
        1,
        1,
        ORG_ID,
        PolicyScope::Device,
        Some(DEV_ID),
        json!({ "website_filter": { "blocked_domains": ["kept.example"] } }),
        None,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let responses = vec![
        // 1. Valid signed envelope -> 200 OK
        (
            "200 OK",
            format!(r#"{{"success":true,"data":{{"version":1,"modules":{{}},"envelope":{valid_env}}}}}"#),
        ),
        // 2. Unsigned legacy response (missing data.envelope) -> must reject fail-closed
        (
            "200 OK",
            r#"{"success":true,"data":{"version":2,"modules":{"website_filter":{"blocked_domains":[]}}}}"#.to_string(),
        ),
        // 3. Backend signing service unavailable -> HTTP 503
        (
            "503 Service Unavailable",
            r#"{"success":false,"error":{"code":"POLICY_SIGNING_UNAVAILABLE","message":"unavailable"}}"#.to_string(),
        ),
    ];

    let server = tokio::spawn(async move {
        for (status, body) in responses {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let raw = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(raw.as_bytes()).await;
        }
    });

    let token = Arc::new(RwLock::new(Some("device-jwt".to_string())));
    let mut syncer =
        PolicySyncer::new_with_tls(DEV_ID, ORG_ID, format!("http://{addr}"), token, false, ts);
    let mut store = PolicyStore::new();

    // 1. Valid signed sync succeeds
    let out1 = syncer.check_and_sync(&mut store).await.unwrap();
    let lkg_hash = match out1 {
        PolicySyncOutcome::Updated { new_hash, .. } => new_hash,
        other => panic!("expected Updated, got {other:?}"),
    };

    // 2. Unsigned response fails closed without mutating PolicyStore or syncer hash
    let err2 = syncer.check_and_sync(&mut store).await;
    assert!(err2.is_err(), "unsigned response must fail closed");
    assert_eq!(store.current_hash(), Some(lkg_hash.as_str()));
    assert_eq!(syncer.current_hash(), Some(lkg_hash.as_str()));

    // 3. HTTP 503 signing-unavailable fails cleanly without mutating LKG
    let out3 = syncer.check_and_sync(&mut store).await.unwrap();
    assert!(matches!(
        out3,
        PolicySyncOutcome::Error(PolicyError::SyncFailed(_))
    ));
    assert_eq!(store.current_hash(), Some(lkg_hash.as_str()));
    assert_eq!(syncer.current_hash(), Some(lkg_hash.as_str()));

    let _ = server.await;
}
