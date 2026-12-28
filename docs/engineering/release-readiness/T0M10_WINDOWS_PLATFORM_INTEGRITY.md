# DEF-031 — Architecture Decision Record: Windows Platform Integrity & Compromised Local Administrator Threat Boundary

- **Mission ID:** `VEYONIX-T0M.10`
- **Defect ID:** `DEF-031`
- **Status:** Architecture Decision Record (Design & Honest Residual-Risk Assessment — **No Fake Software-Only TPM Code Implemented**)
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## 1. Honest Threat Boundary Statement

Veyonix hardens Windows endpoints with:

- Protected WiX v4 NTFS DACLs (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` on `%ProgramData%\Veyonix\trust` and `D:P(A;;FA;;;SY)(A;;FA;;;BA)` on `agent.toml`),
- Symlink & Windows NTFS reparse-point (`FILE_ATTRIBUTE_REPARSE_POINT`) rejection,
- Machine-scoped Windows DPAPI + AES-256-GCM encrypted local storage,
- Ed25519 signed policies (`VEYONIX-POLICY-ENVELOPE-V1`) and trust bundles (`VEYONIX-TRUST-BUNDLE-V1`).

**Explicit Residual Risk:** Neither NTFS ACLs nor Windows DPAPI can defeat an adversary who already possesses full **local `BUILTIN\Administrators`** or **`NT AUTHORITY\SYSTEM`** privileges (or kernel code execution) on the endpoint. A `SYSTEM`-level attacker can stop `VeyonixAgent`, modify `%ProgramData%\Veyonix\agent.toml`, invoke DPAPI as `LocalSystem`, replace the binary (if unsigned/unenforced by Code Integrity), or run `veyonix-agent recover-trust`.

---

## 2. Platform Integrity Hardening Options Evaluated

| Mechanism                                                              | Supported Windows Versions                                                    | Hardware Requirements                                      | Protection Provided Against Local Admin / SYSTEM                                                                                                                                                                | Limitations & Operational Cost                                                                                                                                                         |
| ---------------------------------------------------------------------- | ----------------------------------------------------------------------------- | ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **App Control for Business (WDAC / HVCI)**                             | Windows 10 22H2 (Enterprise/Edu ESU), Windows 11 24H2/25H2/26H2 (Pro/Ent/Edu) | UEFI Secure Boot + Virtualization-Based Security (VBS)     | Prevents even `Administrators`/`SYSTEM` from running unsigned or unauthorized modified `veyonix-agent.exe` binaries when policy is signed and locked in UEFI                                                    | Requires EV Authenticode-signed agent (`DEF-028`) and enterprise Intune/GPO WDAC policy deployment; cannot be self-enforced purely by the agent                                        |
| **TPM 2.0 Hardware-Bound Device Identity & Measured Boot Attestation** | Windows 10 22H2, Windows 11 (TPM 2.0 mandatory on Win11)                      | Discrete or firmware **TPM 2.0** + UEFI Secure Boot        | Binds device Ed25519/ECDSA attestation key (AK) inside non-exportable TPM hardware; PCR 0–7 & TCG boot log attest Secure Boot, HVCI, and WDAC state to the control plane before issuing short-lived device JWTs | Requires Windows CNG PCP (`Microsoft Platform Crypto Provider`) / TBS API integration, vendor EK certificate chain validation on backend, and fallback policy for non-TPM/VM endpoints |
| **Protected Process Light (PPL) Anti-Tamper Service**                  | Windows 10/11                                                                 | Microsoft-approved ELAM / Anti-Malware signing certificate | Prevents `Administrators` and non-PPL `SYSTEM` processes from terminating or injecting into `VeyonixAgent`                                                                                                      | Requires Microsoft Virus Initiative (MVI) / ELAM signing approval — unavailable to unsigned or standard EV-signed services                                                             |
| **Tamper-Evident Security Event Forwarding & Recovery Detection**      | All supported Windows 10/11 builds                                            | None (software + remote SIEM/control plane)                | Detects service stops, unexpected `recover-trust` anchor replacement (`provisioningVersion` jump), DACL weakening, and clock rollback via immediate control-plane telemetry + Windows Event Log forwarding      | Detective rather than preventive; relies on out-of-band SIEM alerting when an endpoint stops reporting                                                                                 |

---

## 3. Architecture Decision & Phased Implementation Plan

1. **Never fabricate TPM attestation:** Software-only mocks or registry flags MUST NOT be presented as hardware-backed attestation.
2. **Short-Term (Implemented / Ready Today):**
   - `T0M10-AUD-002`: NTFS reparse-point & parent-directory symlink checks in `veyonix-config`.
   - `DEF-030`: Control-plane observability for revocation lag, prolonged offline silence, clock rollback alerts, and post-offline reconnection telemetry (`GET /api/v1/policies/trust/observability`).
   - `DEF-025`: Monotonic `provisioningVersion` tracking and `TRUST_ANCHOR_RECOVERED` security events so out-of-band trust-anchor resets are auditable.
3. **Medium-Term (Post-`DEF-028` Authenticode Signing):**
   - Publish signed Windows App Control for Business (WDAC) supplemental policy templates pinning Veyonix's EV Authenticode publisher certificate.
   - Forward agent security events (`TRUST_ANCHOR_RECOVERED`, `POLICY_INVALID_SIGNATURE`, `TRUST_BUNDLE_OFFLINE_STALE`, service stop) to Windows Application/Security Event Log and backend audit ingestion.
4. **Long-Term (Hardware-Backed Enterprise Tier):**
   - Implement Windows TPM 2.0 Attestation Key (AK) enrollment via Windows CNG PCP / TBS + backend EK certificate verification and PCR/Secure Boot quote validation gating short-lived device JWT issuance.
   - Evaluate Microsoft ELAM / PPL enrollment for anti-tamper service protection on high-assurance enterprise fleets.

---

## 4. Residual Risk Summary

Until WDAC + TPM 2.0 measured-boot attestation are deployed on target fleets, Veyonix's Windows security guarantees explicitly assume the local `SYSTEM` / `Administrators` boundary is trusted (or monitored by external EDR/SIEM). Standard unprivileged Windows users (`BUILTIN\Users`) remain strictly blocked from tampering with agent binaries, `agent.toml`, `%ProgramData%\Veyonix\trust`, and encrypted storage.
