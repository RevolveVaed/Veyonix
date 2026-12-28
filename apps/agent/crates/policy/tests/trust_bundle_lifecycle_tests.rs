//! Cross-Language & Adversarial Security Verification Tests for
//! `VEYONIX-TRUST-BUNDLE-V1`, `VEYONIX-TRUST-PROVISIONING-V1`, Offline Clock Semantics (DEF-024),
//! and First-Boot Provisioning / Out-of-Band Root Recovery (DEF-025).
//!
//! Mission: `VEYONIX-T0M.9`

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use chrono::{DateTime, TimeZone, Utc};
use ring::signature::Ed25519KeyPair;
use serde::Deserialize;
use serde_json::json;

use veyonix_policy::{
    apply_first_boot_provisioning, build_policy_signing_message,
    build_trust_bundle_signing_message, canonical_json_string, compute_policy_configuration_hash,
    recover_trust_anchor_out_of_band, verify_signed_policy_envelope_json,
    verify_signed_trust_bundle_json, PolicyAudience, PolicyError, PolicyReplayState,
    ProvisioningOutcome, SignedPolicyEnvelope, SignedTrustBundleEnvelope, TrustAnchorState,
    TrustBundleAudience, TrustFreshnessState, TrustVerificationClock, TrustVerificationOptions,
    VerificationMode, POLICY_ENVELOPE_DOMAIN_V1_STR, POLICY_ENVELOPE_FORMAT_V1,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedTrustVectorsFile {
    protocol: String,
    reference_now_utc: String,
    audience: VectorAudience,
    public_keys: HashMap<String, String>,
    sequential_valid_vectors: Vec<SequentialBundleVector>,
    negative_vectors: NegativeBundleVectors,
    compromised_root_recovery: CompromisedRootRecoveryVector,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorAudience {
    organization_a: String,
    #[allow(dead_code)]
    organization_b: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SequentialBundleVector {
    name: String,
    payload_sha256: String,
    envelope: SignedTrustBundleEnvelope,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NegativeBundleVectors {
    signed_by_policy_key_not_anchor: SignedTrustBundleEnvelope,
    signed_by_revoked_root1: SignedTrustBundleEnvelope,
    wrong_organization_audience: SignedTrustBundleEnvelope,
    invalid_transition_zero_active_roots: SignedTrustBundleEnvelope,
    key_role_separation_violation: SignedTrustBundleEnvelope,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompromisedRootRecoveryVector {
    provisioning_artifact: serde_json::Value,
    recovery_bundle_payload_sha256: String,
}

fn load_shared_trust_vectors() -> SharedTrustVectorsFile {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../../../docs/engineering/policy-integrity/test-vectors/trust-bundle-v1.vectors.json",
    );
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("shared trust-bundle vectors JSON must parse")
}

#[allow(clippy::too_many_arguments)]
fn sign_test_policy(
    seed_hex: &str,
    key_id: &str,
    org_id: &str,
    device_id: &str,
    policy_version: u64,
    sequence: u64,
    config: serde_json::Value,
    rollback: Option<serde_json::Value>,
) -> String {
    let seed = hex::decode(seed_hex).unwrap();
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let policy_hash = compute_policy_configuration_hash(&config).unwrap();
    let mut payload_val = json!({
        "compiledAt": "2026-12-28T10:00:00.000Z",
        "configuration": config,
        "deviceId": device_id,
        "envelopeId": format!("env-{sequence}-{policy_version}"),
        "issuedAt": "2026-12-28T10:00:01.000Z",
        "organizationId": org_id,
        "policyHash": policy_hash,
        "policyId": "pol-1",
        "policyVersion": policy_version,
        "scope": "DEVICE",
        "sequence": sequence,
    });
    if let Some(rb) = rollback {
        payload_val
            .as_object_mut()
            .unwrap()
            .insert("rollback".to_string(), rb);
    }
    let payload_str = canonical_json_string(&payload_val).unwrap();
    let msg =
        build_policy_signing_message(POLICY_ENVELOPE_FORMAT_V1, key_id, payload_str.as_bytes())
            .unwrap();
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

#[test]
fn verifies_shared_cross_language_trust_bundle_vectors_and_all_negative_cases() {
    let vectors = load_shared_trust_vectors();
    assert_eq!(vectors.protocol, "VEYONIX-TRUST-BUNDLE-V1");
    let ref_now = DateTime::parse_from_rfc3339(&vectors.reference_now_utc)
        .unwrap()
        .with_timezone(&Utc);
    let opts = TrustVerificationOptions {
        clock: TrustVerificationClock::Fixed(ref_now),
        clock_skew_tolerance_secs: 300,
        allow_test_keys: true,
        ..TrustVerificationOptions::default()
    };
    let audience = TrustBundleAudience {
        expected_organization_id: &vectors.audience.organization_a,
    };

    let mut anchors = HashMap::new();
    anchors.insert(
        "trust-root-test-v1".to_string(),
        vectors.public_keys["trust-root-test-v1"].clone(),
    );
    let mut state = TrustAnchorState::from_anchors(anchors, HashSet::new());

    // 1. Sequential valid vectors v1 -> v2 (key rotation) -> v3 (root overlap) -> v4 (root-2 revokes root-1)
    for (idx, vec) in vectors.sequential_valid_vectors.iter().enumerate() {
        let raw = serde_json::to_string(&vec.envelope).unwrap();
        let verified = verify_signed_trust_bundle_json(
            &raw,
            &state,
            &audience,
            VerificationMode::LiveSync,
            opts,
        )
        .unwrap_or_else(|e| panic!("vector '{}' failed unexpectedly: {e}", vec.name));
        assert_eq!(verified.payload_sha256, vec.payload_sha256);
        assert_eq!(verified.payload.bundle_version, (idx + 1) as u64);
        assert!(!verified.is_idempotent_redelivery);
        state = verified.next_trust_state;
    }

    assert_eq!(state.active_bundle_version, 4);
    assert!(state.revoked_root_key_ids.contains("trust-root-test-v1"));
    assert!(state.trust_anchors.contains_key("trust-root-test-v2"));
    assert!(!state.trust_anchors.contains_key("trust-root-test-v1"));
    assert!(state
        .revoked_policy_key_ids
        .contains("policy-signing-test-v1"));

    // 2. Idempotent redelivery of v4
    let v4_raw = serde_json::to_string(&vectors.sequential_valid_vectors[3].envelope).unwrap();
    let redelivery = verify_signed_trust_bundle_json(
        &v4_raw,
        &state,
        &audience,
        VerificationMode::LiveSync,
        opts,
    )
    .expect("idempotent v4 redelivery should succeed");
    assert!(redelivery.is_idempotent_redelivery);

    // 3. Invalid signature rejected
    let mut bad_sig = vectors.sequential_valid_vectors[3].envelope.clone();
    bad_sig.signature = format!(
        "{}{}",
        if bad_sig.signature.starts_with('a') {
            "b"
        } else {
            "a"
        },
        &bad_sig.signature[1..]
    );
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &serde_json::to_string(&bad_sig).unwrap(),
            &state,
            &audience,
            VerificationMode::LiveSync,
            opts
        ),
        Err(PolicyError::InvalidSignature)
    ));

    // 4. Wrong signing domain rejected
    let mut wrong_domain = vectors.sequential_valid_vectors[3].envelope.clone();
    wrong_domain.signing_domain = "VEYONIX-POLICY-ENVELOPE-V1".to_string();
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &serde_json::to_string(&wrong_domain).unwrap(),
            &state,
            &audience,
            VerificationMode::LiveSync,
            opts
        ),
        Err(PolicyError::InvalidSigningDomain(_))
    ));

    // 5. Duplicate JSON keys rejected
    let dup_json = format!(
        r#"{{"formatVersion":1,"formatVersion":1,"signingDomain":"VEYONIX-TRUST-BUNDLE-V1","issuerKeyId":"trust-root-test-v2","payload":"{{}}","signature":"{}"}}"#,
        "0".repeat(128)
    );
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &dup_json,
            &state,
            &audience,
            VerificationMode::LiveSync,
            opts
        ),
        Err(PolicyError::DuplicateJsonField(_))
    ));

    // 6. Unknown issuer / operational policy signing key posing as trust anchor rejected
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &serde_json::to_string(&vectors.negative_vectors.signed_by_policy_key_not_anchor)
                .unwrap(),
            &state,
            &audience,
            VerificationMode::LiveSync,
            opts
        ),
        Err(PolicyError::UntrustedTrustAnchor(_))
    ));

    // 7. Revoked issuer (root-1) rejected
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &serde_json::to_string(&vectors.negative_vectors.signed_by_revoked_root1).unwrap(),
            &state,
            &audience,
            VerificationMode::LiveSync,
            opts
        ),
        Err(PolicyError::RevokedTrustAnchor(_))
    ));

    // 8. Unauthorized audience (Org B -> Org A) rejected
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &serde_json::to_string(&vectors.negative_vectors.wrong_organization_audience).unwrap(),
            &state,
            &audience,
            VerificationMode::LiveSync,
            opts
        ),
        Err(PolicyError::AudienceMismatch(_))
    ));

    // 9. Invalid transition leaving zero active anchors rejected
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &serde_json::to_string(
                &vectors
                    .negative_vectors
                    .invalid_transition_zero_active_roots
            )
            .unwrap(),
            &state,
            &audience,
            VerificationMode::LiveSync,
            opts
        ),
        Err(PolicyError::NoActiveTrustAnchor(_))
    ));

    // 10. Key role separation violation rejected
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &serde_json::to_string(&vectors.negative_vectors.key_role_separation_violation)
                .unwrap(),
            &state,
            &audience,
            VerificationMode::LiveSync,
            opts
        ),
        Err(PolicyError::KeyRoleSeparationViolation(_))
    ));

    // 11. Lower bundleVersion replay rejected EVEN when host clock is rolled back to 2020 (DEF-024)
    let mut rollback_test_state = state.clone();
    rollback_test_state.trust_anchors.insert(
        "trust-root-test-v1".to_string(),
        vectors.public_keys["trust-root-test-v1"].clone(),
    );
    rollback_test_state.revoked_root_key_ids.clear();
    let v2_raw = serde_json::to_string(&vectors.sequential_valid_vectors[1].envelope).unwrap();
    let rolled_back_clock = TrustVerificationOptions {
        clock: TrustVerificationClock::Fixed(Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap()),
        clock_skew_tolerance_secs: 300,
        allow_test_keys: true,
        ..TrustVerificationOptions::default()
    };
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &v2_raw,
            &rollback_test_state,
            &audience,
            VerificationMode::LiveSync,
            rolled_back_clock
        ),
        Err(PolicyError::BundleRollbackDetected(_))
    ));
}

#[test]
fn verifies_policy_key_rotation_and_revocation_enforced_end_to_end_on_policy_envelopes() {
    let vectors = load_shared_trust_vectors();
    let ref_now = DateTime::parse_from_rfc3339(&vectors.reference_now_utc)
        .unwrap()
        .with_timezone(&Utc);
    let opts = TrustVerificationOptions {
        clock: TrustVerificationClock::Fixed(ref_now),
        clock_skew_tolerance_secs: 300,
        allow_test_keys: true,
        ..TrustVerificationOptions::default()
    };
    let org_id = &vectors.audience.organization_a;
    let dev_id = "dev-rotation-01";
    let policy_aud = PolicyAudience {
        expected_organization_id: org_id,
        expected_device_id: dev_id,
    };

    let seed_p1 = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    let seed_p2 = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";

    let mut anchors = HashMap::new();
    anchors.insert(
        "trust-root-test-v1".to_string(),
        vectors.public_keys["trust-root-test-v1"].clone(),
    );
    let state0 = TrustAnchorState::from_anchors(anchors, HashSet::new());

    // Apply v1 bundle -> policy-k1 trusted, policy-k2 NOT yet trusted
    let b1 = verify_signed_trust_bundle_json(
        &serde_json::to_string(&vectors.sequential_valid_vectors[0].envelope).unwrap(),
        &state0,
        &TrustBundleAudience {
            expected_organization_id: org_id,
        },
        VerificationMode::LiveSync,
        opts,
    )
    .unwrap();
    let p1_env = sign_test_policy(
        seed_p1,
        "policy-signing-test-v1",
        org_id,
        dev_id,
        1,
        1,
        json!({"k": "v1"}),
        None,
    );
    let p2_env = sign_test_policy(
        seed_p2,
        "policy-signing-test-v2",
        org_id,
        dev_id,
        2,
        2,
        json!({"k": "v2"}),
        None,
    );

    let vp1 = verify_signed_policy_envelope_json(
        &p1_env,
        &b1.derived_policy_trust_store,
        &policy_aud,
        None,
        VerificationMode::LiveSync,
    )
    .expect("k1 policy must verify under bundle v1");
    assert!(matches!(
        verify_signed_policy_envelope_json(
            &p2_env,
            &b1.derived_policy_trust_store,
            &policy_aud,
            Some(&vp1.next_replay_state()),
            VerificationMode::LiveSync
        ),
        Err(PolicyError::UntrustedSigningKey(_))
    ));

    // Apply v2 bundle (adds policy-k2 overlap) -> policy-k2 now verifies!
    let b2 = verify_signed_trust_bundle_json(
        &serde_json::to_string(&vectors.sequential_valid_vectors[1].envelope).unwrap(),
        &b1.next_trust_state,
        &TrustBundleAudience {
            expected_organization_id: org_id,
        },
        VerificationMode::LiveSync,
        opts,
    )
    .unwrap();
    let vp2 = verify_signed_policy_envelope_json(
        &p2_env,
        &b2.derived_policy_trust_store,
        &policy_aud,
        Some(&vp1.next_replay_state()),
        VerificationMode::LiveSync,
    )
    .expect("k2 policy must verify after bundle v2 rotation");

    // Apply v3 bundle (revokes policy-k1) -> any new policy signed by policy-k1 is REJECTED with RevokedSigningKey!
    let b3 = verify_signed_trust_bundle_json(
        &serde_json::to_string(&vectors.sequential_valid_vectors[2].envelope).unwrap(),
        &b2.next_trust_state,
        &TrustBundleAudience {
            expected_organization_id: org_id,
        },
        VerificationMode::LiveSync,
        opts,
    )
    .unwrap();
    let revoked_k1_env = sign_test_policy(
        seed_p1,
        "policy-signing-test-v1",
        org_id,
        dev_id,
        3,
        3,
        json!({"k": "v3-from-compromised-k1"}),
        None,
    );
    assert!(matches!(
        verify_signed_policy_envelope_json(
            &revoked_k1_env,
            &b3.derived_policy_trust_store,
            &policy_aud,
            Some(&vp2.next_replay_state()),
            VerificationMode::LiveSync
        ),
        Err(PolicyError::RevokedSigningKey(_))
    ));

    // Authorized offline-device rollback signed by active policy-k2 still verifies cleanly!
    let rb_env = sign_test_policy(
        seed_p2,
        "policy-signing-test-v2",
        org_id,
        dev_id,
        1,
        3,
        json!({"k": "v1"}),
        Some(json!({ "targetPolicyVersion": 1, "reason": "Admin rollback to v1" })),
    );
    let vrb = verify_signed_policy_envelope_json(
        &rb_env,
        &b3.derived_policy_trust_store,
        &policy_aud,
        Some(&PolicyReplayState {
            last_accepted_sequence: 2,
            last_accepted_policy_version: 2,
            last_envelope_id: vp2.payload.envelope_id.clone(),
            last_policy_hash: vp2.payload.policy_hash.clone(),
        }),
        VerificationMode::LiveSync,
    )
    .expect("authorized rollback signed by rotated policy-k2 must verify");
    assert!(vrb.is_authorized_rollback);
}

#[test]
fn enforces_offline_clock_semantics_skew_expiry_missing_time_and_stale_grace() {
    let vectors = load_shared_trust_vectors();
    let org_id = &vectors.audience.organization_a;
    let audience = TrustBundleAudience {
        expected_organization_id: org_id,
    };

    let mut anchors = HashMap::new();
    anchors.insert(
        "trust-root-test-v1".to_string(),
        vectors.public_keys["trust-root-test-v1"].clone(),
    );
    let state0 = TrustAnchorState::from_anchors(anchors, HashSet::new());
    let v1_raw = serde_json::to_string(&vectors.sequential_valid_vectors[0].envelope).unwrap();

    // 1. Live sync within 300s clock skew (issuedAt=10:00:00Z, host clock=09:56:00Z -> 240s behind) ACCEPTED
    let within_skew = TrustVerificationOptions {
        clock: TrustVerificationClock::Fixed(Utc.with_ymd_and_hms(2026, 12, 28, 9, 56, 0).unwrap()),
        clock_skew_tolerance_secs: 300,
        allow_test_keys: true,
        ..TrustVerificationOptions::default()
    };
    let ok = verify_signed_trust_bundle_json(
        &v1_raw,
        &state0,
        &audience,
        VerificationMode::LiveSync,
        within_skew,
    )
    .expect("within clock skew tolerance should succeed");

    // 2. Live sync beyond skew (host clock 10 minutes behind issuedAt) REJECTED
    let too_early = TrustVerificationOptions {
        clock: TrustVerificationClock::Fixed(Utc.with_ymd_and_hms(2026, 12, 28, 9, 50, 0).unwrap()),
        clock_skew_tolerance_secs: 300,
        allow_test_keys: true,
        ..TrustVerificationOptions::default()
    };
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &v1_raw,
            &state0,
            &audience,
            VerificationMode::LiveSync,
            too_early
        ),
        Err(PolicyError::BundleNotYetValid(_))
    ));

    // 3. Live sync after expiresAt (2027-03-28) REJECTED with BundleExpired
    let expired_opts = TrustVerificationOptions {
        clock: TrustVerificationClock::Fixed(Utc.with_ymd_and_hms(2028, 1, 1, 0, 0, 0).unwrap()),
        clock_skew_tolerance_secs: 300,
        allow_test_keys: true,
        ..TrustVerificationOptions::default()
    };
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &v1_raw,
            &state0,
            &audience,
            VerificationMode::LiveSync,
            expired_opts
        ),
        Err(PolicyError::BundleExpired(_))
    ));

    // 4. Offline boot restore AFTER expiresAt PRESERVES LKG with stale_offline_grace = true!
    let offline_stale = verify_signed_trust_bundle_json(
        &v1_raw,
        &ok.next_trust_state,
        &audience,
        VerificationMode::OfflineBootRestore,
        expired_opts,
    )
    .expect("offline boot restore must preserve authentic LKG past expiresAt");
    assert!(offline_stale.stale_offline_grace);
    assert!(!offline_stale.clock_rollback_suspected);

    // 5. Missing/unavailable system clock during offline boot still verifies cryptographic integrity & flags clock_rollback_suspected
    let missing_clock = TrustVerificationOptions {
        clock: TrustVerificationClock::Unavailable,
        clock_skew_tolerance_secs: 300,
        allow_test_keys: true,
        ..TrustVerificationOptions::default()
    };
    let offline_no_clock = verify_signed_trust_bundle_json(
        &v1_raw,
        &ok.next_trust_state,
        &audience,
        VerificationMode::OfflineBootRestore,
        missing_clock,
    )
    .expect("offline boot restore must handle unavailable system clock safely");
    assert!(offline_no_clock.clock_rollback_suspected);
}

#[test]
fn enforces_first_boot_provisioning_and_out_of_band_compromised_root_recovery() {
    let vectors = load_shared_trust_vectors();
    let org_id = &vectors.audience.organization_a;
    let ref_now = DateTime::parse_from_rfc3339(&vectors.reference_now_utc)
        .unwrap()
        .with_timezone(&Utc);
    let opts = TrustVerificationOptions {
        clock: TrustVerificationClock::Fixed(ref_now),
        clock_skew_tolerance_secs: 300,
        allow_test_keys: true,
        ..TrustVerificationOptions::default()
    };

    // 1. First boot with empty trust state fails closed on trust-bundle verification
    let empty = TrustAnchorState::default();
    let v1_raw = serde_json::to_string(&vectors.sequential_valid_vectors[0].envelope).unwrap();
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &v1_raw,
            &empty,
            &TrustBundleAudience {
                expected_organization_id: org_id
            },
            VerificationMode::LiveSync,
            opts
        ),
        Err(PolicyError::TrustAnchorUnavailable(_))
    ));

    // 2. Malformed artifact & private-key injection rejected fail-closed
    assert!(matches!(
        apply_first_boot_provisioning(
            r#"{"formatVersion":1,"artifactType":"VEYONIX-TRUST-PROVISIONING-V1","trustAnchors":{}}"#,
            Some(org_id),
            None,
            opts
        ),
        Err(PolicyError::InvalidProvisioningArtifact(_))
    ));
    assert!(matches!(
        apply_first_boot_provisioning(
            concat!("-----BEGIN ", "PRIVATE KEY-----fake"),
            Some(org_id),
            None,
            opts
        ),
        Err(PolicyError::InvalidProvisioningArtifact(_))
    ));

    // 3. Valid first-boot provisioning succeeds with embedded verified initialTrustBundle
    let valid_prov = json!({
        "formatVersion": 1,
        "artifactType": "VEYONIX-TRUST-PROVISIONING-V1",
        "provisioningId": "prov-initial-001",
        "provisioningVersion": 1,
        "organizationId": org_id,
        "trustAnchors": {
            "trust-root-test-v1": vectors.public_keys["trust-root-test-v1"]
        },
        "initialTrustBundle": vectors.sequential_valid_vectors[0].envelope,
        "createdAt": "2026-12-28T10:00:00.000Z"
    });
    let valid_prov_raw = serde_json::to_string(&valid_prov).unwrap();
    let (provisioned_state, outcome) =
        apply_first_boot_provisioning(&valid_prov_raw, Some(org_id), None, opts)
            .expect("valid first-boot provisioning must succeed");
    assert!(matches!(
        outcome,
        ProvisioningOutcome::Provisioned {
            provisioning_version: 1,
            anchor_count: 1,
            applied_initial_bundle_version: Some(1),
            ..
        }
    ));

    // 4. Repeated identical provisioning is idempotent
    let (_same_state, repeat_outcome) = apply_first_boot_provisioning(
        &valid_prov_raw,
        Some(org_id),
        Some(&provisioned_state),
        opts,
    )
    .expect("identical repeat provisioning must be idempotent");
    assert!(matches!(
        repeat_outcome,
        ProvisioningOutcome::AlreadyProvisionedIdentical { .. }
    ));

    // 5. Unauthorized silent replacement after trust is established MUST FAIL CLOSED!
    let rogue_prov_raw =
        serde_json::to_string(&vectors.compromised_root_recovery.provisioning_artifact).unwrap();
    assert!(matches!(
        apply_first_boot_provisioning(
            &rogue_prov_raw,
            Some(org_id),
            Some(&provisioned_state),
            opts
        ),
        Err(PolicyError::TrustAlreadyProvisioned(_))
    ));

    // 6. Explicit out-of-band recovery WITHOUT confirm_root_reset or WITHOUT reason MUST FAIL
    assert!(matches!(
        recover_trust_anchor_out_of_band(
            &rogue_prov_raw,
            Some(org_id),
            Some(&provisioned_state),
            "INC-COMPROMISE-01",
            false,
            opts
        ),
        Err(PolicyError::InvalidProvisioningArtifact(_))
    ));
    assert!(matches!(
        recover_trust_anchor_out_of_band(
            &rogue_prov_raw,
            Some(org_id),
            Some(&provisioned_state),
            " ",
            true,
            opts
        ),
        Err(PolicyError::InvalidProvisioningArtifact(_))
    ));

    // 7. Explicit out-of-band compromised-root recovery WITH confirm_root_reset=true + reason SUCCEEDS
    let (recovered_state, rec_outcome) = recover_trust_anchor_out_of_band(
        &rogue_prov_raw,
        Some(org_id),
        Some(&provisioned_state),
        "INC-2026-ROOT-COMPROMISE",
        true,
        opts,
    )
    .expect("explicit out-of-band compromised-root recovery must succeed");
    assert!(matches!(
        rec_outcome,
        ProvisioningOutcome::Provisioned {
            provisioning_version: 2,
            anchor_count: 1,
            applied_initial_bundle_version: Some(1),
            ..
        }
    ));
    assert!(recovered_state
        .trust_anchors
        .contains_key("trust-root-test-v3"));
    assert!(recovered_state
        .revoked_root_key_ids
        .contains("trust-root-test-v1"));
    assert_eq!(
        recovered_state.active_bundle_sha256.as_deref(),
        Some(
            vectors
                .compromised_root_recovery
                .recovery_bundle_payload_sha256
                .as_str()
        )
    );

    // Ensure raw signing transcript helper matches expected length-prefixed layout
    let msg = build_trust_bundle_signing_message(1, "r1", b"{}").unwrap();
    assert_eq!(&msg[..23], b"VEYONIX-TRUST-BUNDLE-V1");
}

#[test]
fn rejects_rfc8032_and_dev_test_trust_anchors_in_production_mode() {
    let vectors = load_shared_trust_vectors();
    let org_id = &vectors.audience.organization_a;
    let ref_now = DateTime::parse_from_rfc3339(&vectors.reference_now_utc)
        .unwrap()
        .with_timezone(&Utc);
    let prod_opts = TrustVerificationOptions {
        clock: TrustVerificationClock::Fixed(ref_now),
        ..TrustVerificationOptions::default()
    };
    assert!(!prod_opts.allow_test_keys);

    let prod_named_rfc8032 = json!({
        "formatVersion": 1,
        "artifactType": "VEYONIX-TRUST-PROVISIONING-V1",
        "provisioningId": "prov-prod-rfc8032-accident",
        "provisioningVersion": 1,
        "organizationId": org_id,
        "trustAnchors": {
            "prod-root-2026": vectors.public_keys["trust-root-test-v1"]
        },
        "createdAt": "2026-12-28T10:00:00.000Z"
    })
    .to_string();
    assert!(matches!(
        apply_first_boot_provisioning(&prod_named_rfc8032, Some(org_id), None, prod_opts),
        Err(PolicyError::InvalidProvisioningArtifact(_))
    ));

    let mut anchors = HashMap::new();
    anchors.insert(
        "trust-root-test-v1".to_string(),
        vectors.public_keys["trust-root-test-v1"].clone(),
    );
    let state0 = TrustAnchorState::from_anchors(anchors, HashSet::new());
    let v1_raw = serde_json::to_string(&vectors.sequential_valid_vectors[0].envelope).unwrap();
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &v1_raw,
            &state0,
            &TrustBundleAudience {
                expected_organization_id: org_id
            },
            VerificationMode::LiveSync,
            prod_opts,
        ),
        Err(PolicyError::InvalidEnvelope(_))
    ));
}

#[test]
fn enforces_prolonged_offline_freshness_states_and_multi_rotation_reconnection_recovery() {
    let vectors = load_shared_trust_vectors();
    let org_id = &vectors.audience.organization_a;
    let audience = TrustBundleAudience {
        expected_organization_id: org_id,
    };
    let ref_now = DateTime::parse_from_rfc3339(&vectors.reference_now_utc)
        .unwrap()
        .with_timezone(&Utc);
    let base_opts = TrustVerificationOptions {
        clock: TrustVerificationClock::Fixed(ref_now),
        clock_skew_tolerance_secs: 300,
        allow_test_keys: true,
        ..TrustVerificationOptions::default()
    };

    let empty = TrustAnchorState::default();
    assert_eq!(
        empty
            .evaluate_freshness(Some(ref_now), 300, None, false)
            .freshness_state,
        TrustFreshnessState::Unprovisioned
    );

    let mut anchors = HashMap::new();
    anchors.insert(
        "trust-root-test-v1".to_string(),
        vectors.public_keys["trust-root-test-v1"].clone(),
    );
    let state0 = TrustAnchorState::from_anchors(anchors, HashSet::new());
    assert_eq!(
        state0
            .evaluate_freshness(Some(ref_now), 300, None, false)
            .freshness_state,
        TrustFreshnessState::Unavailable
    );

    let v1_raw = serde_json::to_string(&vectors.sequential_valid_vectors[0].envelope).unwrap();
    let ver1 = verify_signed_trust_bundle_json(
        &v1_raw,
        &state0,
        &audience,
        VerificationMode::LiveSync,
        base_opts,
    )
    .expect("v1 sync succeeds");
    assert_eq!(
        ver1.next_trust_state
            .evaluate_freshness(Some(ref_now), 300, Some(86_400 * 30), false)
            .freshness_state,
        TrustFreshnessState::Fresh
    );
    assert!(ver1.next_trust_state.last_synced_at.is_some());

    // Prolonged offline past expiresAt -> AuthenticStale by default (no arbitrary breakage)
    let prolonged_offline = Utc.with_ymd_and_hms(2027, 6, 1, 0, 0, 0).unwrap();
    let stale_summary = ver1.next_trust_state.evaluate_freshness(
        Some(prolonged_offline),
        300,
        Some(86_400 * 30),
        false,
    );
    assert_eq!(
        stale_summary.freshness_state,
        TrustFreshnessState::AuthenticStale
    );
    assert!(stale_summary.stale_for_secs > 86_400 * 30);

    // Explicit org policy opt-in enforce_expiry = true -> ExpiredByPolicy
    let enforced_summary = ver1.next_trust_state.evaluate_freshness(
        Some(prolonged_offline),
        300,
        Some(86_400 * 30),
        true,
    );
    assert_eq!(
        enforced_summary.freshness_state,
        TrustFreshnessState::ExpiredByPolicy
    );
    assert!(matches!(
        verify_signed_trust_bundle_json(
            &v1_raw,
            &ver1.next_trust_state,
            &audience,
            VerificationMode::OfflineBootRestore,
            TrustVerificationOptions {
                clock: TrustVerificationClock::Fixed(prolonged_offline),
                clock_skew_tolerance_secs: 300,
                allow_test_keys: true,
                max_offline_staleness_secs: Some(86_400 * 30),
                enforce_configured_expiry: true,
            }
        ),
        Err(PolicyError::BundleExpired(_))
    ));

    // Reconnection after skipping v2 -> converges cleanly through v3 (policy-v1 revoked, root-v2 added) and v4 (root-v1 revoked)
    let v3_raw = serde_json::to_string(&vectors.sequential_valid_vectors[2].envelope).unwrap();
    let ver3 = verify_signed_trust_bundle_json(
        &v3_raw,
        &ver1.next_trust_state,
        &audience,
        VerificationMode::LiveSync,
        base_opts,
    )
    .expect("reconnected device must converge cleanly across skipped v2 to v3");
    assert_eq!(ver3.payload.bundle_version, 3);
    assert!(ver3
        .derived_policy_trust_store
        .revoked_key_ids
        .contains("policy-signing-test-v1"));

    let v4_raw = serde_json::to_string(&vectors.sequential_valid_vectors[3].envelope).unwrap();
    let ver4 = verify_signed_trust_bundle_json(
        &v4_raw,
        &ver3.next_trust_state,
        &audience,
        VerificationMode::LiveSync,
        base_opts,
    )
    .expect("device must converge to v4 signed by new root-v2");
    assert_eq!(ver4.payload.bundle_version, 4);
    assert!(ver4
        .next_trust_state
        .revoked_root_key_ids
        .contains("trust-root-test-v1"));
}
