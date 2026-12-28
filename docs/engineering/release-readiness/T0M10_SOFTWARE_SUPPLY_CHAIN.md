# DEF-029 — Software Supply-Chain Integrity, SBOM & Release Provenance

- **Mission ID:** `VEYONIX-T0M.10`
- **Defect ID:** `DEF-029`
- **Local Tooling & Automated Verification Status:** **`PASS`** _(zero-dependency CycloneDX 1.5 SBOM + SHA256SUMS + SLSA v1.0 Provenance generator & verifier implemented and tested)_
- **Hosted GitHub Artifact Attestations Status:** **`PENDING`** _(template ready at `infra/ci-templates/supply-chain-attestation.yml`; awaiting owner activation with `workflow` scope)_
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## 1. Supply-Chain Controls Implemented

| Control                                                | Implementation                                                                                                                                                                                                                                                                                                                                                                            | Verification                                                                                                        |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| **Pinned Dependencies & Toolchains**                   | `pnpm install --frozen-lockfile` (`pnpm-lock.yaml`, pnpm `9.15.9`, Node `22`); `cargo ... --locked` (`apps/agent/Cargo.lock`); WiX pinned `4.0.6`; **every third-party GitHub Action** in `infra/ci-templates/*.yml` pinned by upstream-verified full 40-char commit SHA (`T0M11-REV-002`)                                                                                                | Enforced in `.github/workflows/ci.yml`, `infra/ci-templates/*.yml`, and `SupplyChainAndReleaseVerification.test.ts` |
| **CycloneDX 1.5 SBOM Generation**                      | `scripts/supply-chain/generate-sbom-and-provenance.mjs` (zero external dependencies; parses exact pinned `pnpm-lock.yaml` and `apps/agent/Cargo.lock` packages, versions, `pkg:npm/*` and `pkg:cargo/*` purls, and SHA-512/SHA-256 integrity hashes)                                                                                                                                      | Automated unit test verifies both npm & cargo ecosystems (>100 components)                                          |
| **Canonical SHA-256 Artifact Manifest**                | Emits `SHA256SUMS.json` binding lockfiles, SBOM, release binaries/MSI, Git commit SHA, branch, repository, and explicit `signingState`                                                                                                                                                                                                                                                    | Automated unit test verifies exact SHA-256 parity and tamper rejection                                              |
| **SLSA Provenance v1.0 (`in-toto`)**                   | Emits `veyonix-provenance.intoto.json` (`https://in-toto.io/Statement/v1` + `https://slsa.dev/provenance/v1`) linking source commit, builder/workflow run ID, lockfile SHA-256s, toolchain versions (`node`, `pnpm`, `rustc`), artifact digests, and signing state                                                                                                                        | Independently verified by `scripts/supply-chain/verify-release-provenance.mjs`                                      |
| **Downloaded Artifact Verification**                   | `verify-release-provenance.mjs` fails closed on SBOM tampering, lockfile drift, artifact digest mismatch, missing artifacts, or `--require-production-signed` violation                                                                                                                                                                                                                   | Automated tamper & unsigned rejection tests passing                                                                 |
| **CI Permission Minimization & Build/Sign Separation** | Top-level `permissions: {}` in both templates; `supply-chain-attestation.yml` strictly splits Job A (`verify-sbom-and-provenance`: `contents: read` only, safe on untrusted PRs) from Job B (`attest-main-artifacts`: `push` to `refs/heads/main` only, clean checkout of `github.sha`, job-scoped `id-token: write` + `attestations: write`, zero `download-artifact`) (`T0M11-REV-002`) | Audited & regression-tested in `SupplyChainAndReleaseVerification.test.ts`                                          |
| **Dependency Security Audit**                          | `pnpm audit --prod --audit-level=high` fails CI on any High/Critical production advisory                                                                                                                                                                                                                                                                                                  | Verified passing in hosted CI Run #12 (`Dependency Security Audit`)                                                 |

---

## 2. Usage

```bash
# Generate CycloneDX 1.5 SBOM, SHA256SUMS.json, and SLSA v1.0 Provenance
node scripts/supply-chain/generate-sbom-and-provenance.mjs \
  --out-dir ./release-evidence \
  --artifact ./apps/agent/dist-windows/veyonix-agent-0.1.0-x64.msi \
  --signing-state UNSIGNED_DEV_ARTIFACT

# Independently verify integrity (add --require-production-signed for production gates)
node scripts/supply-chain/verify-release-provenance.mjs \
  --bundle-dir ./release-evidence \
  --artifact-dir ./apps/agent/dist-windows
```

---

## 3. External Prerequisites for Full SLSA Level 3 / Hosted Attestations

1. Activate `infra/ci-templates/supply-chain-attestation.yml` as `.github/workflows/supply-chain-attestation.yml` using an owner token with `workflow` scope (or unlocked SSH key) so GitHub Artifact Attestations (`actions/attest-build-provenance@4d101475...` `v4.2.2` + `actions/attest-sbom@c6043329...` `v4.1.0`) mint OIDC-signed Sigstore bundles strictly on `main` pushes.
2. Verify downloaded release artifacts with `gh attestation verify <artifact> --repo RevolveVaed/Veyonix` prior to institutional pilot rollout.
3. Add `cargo audit` (RustSec advisory check) to the Rust CI job alongside `pnpm audit --prod` when workflow edits are activated.
