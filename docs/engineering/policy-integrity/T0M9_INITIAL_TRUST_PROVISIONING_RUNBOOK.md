# Veyonix Initial Trust Provisioning Runbook (DEF-025)

- **Mission:** `VEYONIX-T0M.9`
- **Protocol:** `VEYONIX-TRUST-PROVISIONING-V1`

---

## 1. Fail-Closed Default Guarantee

Fresh Veyonix agent binaries and MSI packages ship with **empty** `[policy.trusted_keys]` and **empty** `[policy.trust_anchors]`. Until valid Trust Anchor public keys are provisioned out-of-band:

- No policy envelope is accepted.
- No dynamic trust bundle is accepted.
- No unauthenticated network endpoint can inject trust anchors.

---

## 2. Preparing the Provisioning Artifact

1. Export **only** the organization's active Trust Anchor Ed25519 **public** key (64 lowercase hex characters) and optionally the latest signed `VEYONIX-TRUST-BUNDLE-V1` envelope from `GET /api/v1/policies/trust/bundles/current`.
2. Construct `bootstrap-trust.json` conforming strictly to `VEYONIX-TRUST-PROVISIONING-V1`:
   ```json
   {
     "formatVersion": 1,
     "artifactType": "VEYONIX-TRUST-PROVISIONING-V1",
     "provisioningId": "prov-org-2026-q4-001",
     "provisioningVersion": 1,
     "organizationId": "<organization-uuid>",
     "trustAnchors": {
       "trust-root-prod-2026-v1": "<64-char lowercase hex public key>"
     },
     "initialTrustBundle": { "...": "optional pre-signed VEYONIX-TRUST-BUNDLE-V1" },
     "createdAt": "2026-12-28T12:00:00.000Z"
   }
   ```
3. **Never** include private keys or PEM private key blocks — the agent rejects any artifact containing private-key material.

---

## 3. Deploying to Endpoints

### Option A — Windows MDM / GPO / MSI Deployment

1. Install `veyonix-agent-<version>-x64.msi`, which creates `%ProgramData%\Veyonix\trust` locked to `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`.
2. Stage `bootstrap-trust.json` inside `%ProgramData%\Veyonix\trust\bootstrap-trust.json` inheriting `SY` + `BA`-only ACLs.
3. Set `trust_provisioning_path = "C:\\ProgramData\\Veyonix\\trust\\bootstrap-trust.json"` in `%ProgramData%\Veyonix\agent.toml` (also protected with `D:P(A;;FA;;;SY)(A;;FA;;;BA)`), OR invoke directly from an elevated deployment script:
   ```powershell
   & "C:\Program Files\Veyonix\Agent\veyonix-agent.exe" provision-trust `
     --config "C:\ProgramData\Veyonix\agent.toml" `
     --file "C:\ProgramData\Veyonix\trust\bootstrap-trust.json" `
     --organization-id "<organization-uuid>"
   ```

### Option B — Linux Development / Test Host

1. Set `chmod 0600` on both `agent.toml` and `bootstrap-trust.json` (world/group-readable or symlinked files are rejected when `enforce_config_permissions = true`).
2. Run:
   ```bash
   veyonix-agent provision-trust --config /etc/veyonix/agent.toml --file /var/lib/veyonix/trust/bootstrap-trust.json
   ```

---

## 4. Repeat Provisioning & Anti-Hijack Protection

- Supplying the **exact same** `provisioningId`, `organizationId`, and `trustAnchors` again returns `AlreadyProvisionedIdentical` (safe idempotent deployment retry).
- Supplying **different** anchors or a different `provisioningId` once trust is already established **fails closed (`TrustAlreadyProvisioned`)**, preventing rogue re-provisioning scripts from silently hijacking the Trust Anchor.
- To legitimately replace an established anchor during an incident, follow [T0M9_ROOT_COMPROMISE_RECOVERY_PROCEDURE.md](file:///home/vaed/.gemini/antigravity/brain/f3160688-e2ba-4d83-9dfb-b60eb870825a/scratch/revolvevaed-sha256-migration/docs/engineering/policy-integrity/T0M9_ROOT_COMPROMISE_RECOVERY_PROCEDURE.md).
