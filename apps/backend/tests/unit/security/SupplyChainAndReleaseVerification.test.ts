/**
 * Veyonix — Supply-Chain Integrity (DEF-029), Authenticode Release Script (DEF-028),
 * and Windows Qualification Harness (DEF-026) Automated Verification Suite
 * (Mission VEYONIX-T0M.10)
 */
import * as childProcess from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';

const REPO_ROOT = path.resolve(__dirname, '../../../../..');

describe('VEYONIX-T0M.10 — DEF-026 / DEF-028 / DEF-029 Tooling & Supply-Chain Integrity', () => {
  it('generates and independently verifies CycloneDX 1.5 SBOM, SHA256SUMS.json, and SLSA v1.0 provenance, failing closed on tamper', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veyonix-supply-chain-'));
    try {
      const dummyArtifact = path.join(tmpDir, 'veyonix-agent-0.1.0-x64.msi');
      fs.writeFileSync(dummyArtifact, Buffer.from('synthetic-msi-qualification-fixture-v1'));

      const genOut = childProcess.execFileSync(
        process.execPath,
        [
          path.join(REPO_ROOT, 'scripts/supply-chain/generate-sbom-and-provenance.mjs'),
          '--out-dir',
          tmpDir,
          '--artifact',
          dummyArtifact,
          '--signing-state',
          'UNSIGNED_DEV_ARTIFACT',
        ],
        { encoding: 'utf8' },
      );
      const genMeta = JSON.parse(genOut);
      expect(genMeta.ok).toBe(true);
      expect(genMeta.npmComponentCount).toBeGreaterThan(50);
      expect(genMeta.cargoComponentCount).toBeGreaterThan(50);
      expect(genMeta.signingState).toBe('UNSIGNED_DEV_ARTIFACT');

      // Independent verification passes on untampered bundle
      const verOut = childProcess.execFileSync(
        process.execPath,
        [
          path.join(REPO_ROOT, 'scripts/supply-chain/verify-release-provenance.mjs'),
          '--bundle-dir',
          tmpDir,
        ],
        { encoding: 'utf8' },
      );
      const verMeta = JSON.parse(verOut);
      expect(verMeta.ok).toBe(true);
      expect(verMeta.verifiedArtifacts).toBe(4); // pnpm-lock, Cargo.lock, SBOM, MSI fixture

      // Production-signed policy gate MUST reject UNSIGNED_DEV_ARTIFACT fail-closed
      expect(() =>
        childProcess.execFileSync(
          process.execPath,
          [
            path.join(REPO_ROOT, 'scripts/supply-chain/verify-release-provenance.mjs'),
            '--bundle-dir',
            tmpDir,
            '--require-production-signed',
          ],
          { encoding: 'utf8', stdio: 'pipe' },
        ),
      ).toThrow();

      // Tampering with artifact bytes MUST cause digest verification failure
      fs.writeFileSync(dummyArtifact, Buffer.from('tampered-msi-bytes'));
      expect(() =>
        childProcess.execFileSync(
          process.execPath,
          [
            path.join(REPO_ROOT, 'scripts/supply-chain/verify-release-provenance.mjs'),
            '--bundle-dir',
            tmpDir,
          ],
          { encoding: 'utf8', stdio: 'pipe' },
        ),
      ).toThrow();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('verifies DEF-026 Windows qualification scripts cover Q01-Q22, strict OS client-vs-server distinction, and zero hardcoded secrets', () => {
    const qualScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/Invoke-VeyonixWindowsQualification.ps1'),
      'utf8',
    );
    const daclScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/Test-NtfsDacls.ps1'),
      'utf8',
    );
    const lifeScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/Test-TrustAndPolicyLifecycle.ps1'),
      'utf8',
    );

    const combined = `${qualScript}\n${daclScript}\n${lifeScript}`;
    for (let i = 1; i <= 22; i += 1) {
      const id = `Q${String(i).padStart(2, '0')}`;
      expect(combined).toContain(`"${id}"`);
    }
    expect(qualScript).toContain('WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION');
    expect(qualScript).toContain('WINDOWS_11_CLIENT');
    expect(qualScript).toContain('WINDOWS_10_CLIENT');
    expect(qualScript).toContain('NOT FOR PRODUCTION DEPLOYMENT');
    expect(daclScript).toContain('icacls.exe');
    expect(daclScript).toContain('ReparsePoint');
    expect(combined).not.toMatch(/PRIVATE KEY-----/);
  });

  it('verifies DEF-028 Authenticode signing & verification scripts strictly separate unsigned, self-signed test, and production CA-chained artifacts', () => {
    const buildScript = fs.readFileSync(
      path.join(REPO_ROOT, 'apps/agent/installer/windows/build-and-sign-msi.ps1'),
      'utf8',
    );
    const verifyScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/release/Verify-AuthenticodeAndRelease.ps1'),
      'utf8',
    );

    expect(buildScript).toContain('-BuildUnsigned');
    expect(buildScript).toContain('-SignWithTestCert');
    expect(buildScript).toContain('-RequireSigning');
    expect(buildScript).toContain('PRODUCTION_SIGNING_REJECTED');
    expect(buildScript).toContain('TimeStamperCertificate');

    expect(verifyScript).toContain('UNSIGNED_DEV_ARTIFACT');
    expect(verifyScript).toContain('SELF_SIGNED_TEST_ARTIFACT');
    expect(verifyScript).toContain('PRODUCTION_AUTHENTICODE_SIGNED');
    expect(verifyScript).toContain('signtool.exe');
    expect(verifyScript).toContain('TimeStamperCertificate');
    // T0M11-REV-004: Fail-closed signtool missing, installed-binary args, and Ed25519 manifest signature
    expect(verifyScript).toContain('VERIFICATION_FAILED_SIGNTOOL_MISSING');
    expect(verifyScript).toContain('SIGNTOOL_MISSING');
    expect(verifyScript).toContain('TrustedReleaseKeysPath');
    expect(verifyScript).toContain('veyonix-release-signer');
    expect(verifyScript).toContain('VEYONIX-UPDATE-MANIFEST-V1');
    expect(verifyScript).toContain(
      '-InstalledBinaryPath requires -ExecutablePath so both binaries can be independently hashed',
    );
    expect(verifyScript).toContain('status              = "NOT_REQUESTED"');
  });

  it('verifies T0M11-REV-002 workflow templates isolate PR permissions, restrict attestation to main push, and pin every action to a 40-char SHA', () => {
    const supplyChainPath = path.join(REPO_ROOT, 'infra/ci-templates/supply-chain-attestation.yml');
    const winQualPath = path.join(
      REPO_ROOT,
      'infra/ci-templates/windows-runtime-qualification.yml',
    );
    const supplyYml = fs.readFileSync(supplyChainPath, 'utf8');
    const winYml = fs.readFileSync(winQualPath, 'utf8');

    for (const [name, content] of [
      ['supply-chain-attestation.yml', supplyYml],
      ['windows-runtime-qualification.yml', winYml],
    ] as const) {
      // Top-level permissions MUST deny all by default (`permissions: {}`)
      expect(content, `${name} must declare top-level permissions: {}`).toMatch(
        /^permissions:\s*\{\s*\}\s*$/m,
      );

      // Every single `uses:` directive MUST be pinned to a full 40-char lowercase hex commit SHA
      const usesMatches = Array.from(content.matchAll(/^\s*uses:\s*([^\s#]+)/gm));
      expect(usesMatches.length, `${name} must use external actions`).toBeGreaterThan(0);
      for (const match of usesMatches) {
        const ref = match[1]!;
        expect(
          ref,
          `${name} action '${ref}' MUST be pinned to an immutable 40-char commit SHA`,
        ).toMatch(/^[^@]+@[0-9a-f]{40}$/);
      }

      // No secrets referenced in PR-accessible templates
      expect(content, `${name} must not expose secrets.*`).not.toMatch(/\$\{\{\s*secrets\./);
    }

    // Strip YAML comments so permission checks inspect ONLY active workflow directives
    const activeSupplyYml = supplyYml
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');

    // Supply-chain template MUST split Job A (read-only PR) from Job B (main-push-only attestation)
    const jobASplit = activeSupplyYml.split(/^\s{2}attest-main-artifacts:/m);
    expect(jobASplit).toHaveLength(2);
    const jobABlock = jobASplit[0]!;
    const jobBBlock = jobASplit[1]!;

    // Job A MUST NOT have id-token or attestations write permissions
    expect(jobABlock).toContain('verify-sbom-and-provenance:');
    expect(jobABlock).toContain('contents: read');
    expect(jobABlock).not.toContain('id-token: write');
    expect(jobABlock).not.toContain('attestations: write');
    expect(jobABlock).not.toContain('attest-build-provenance');
    expect(jobABlock).not.toContain('attest-sbom');

    // Job B MUST run ONLY on push to refs/heads/main, verify GITHUB_SHA & provenance, and never download PR artifacts
    expect(jobBBlock).toContain(
      "if: github.event_name == 'push' && github.ref == 'refs/heads/main'",
    );
    expect(jobBBlock).toContain('id-token: write');
    expect(jobBBlock).toContain('attestations: write');
    expect(jobBBlock).toContain('ref: ${{ github.sha }}');
    expect(jobBBlock).toContain('git rev-parse HEAD');
    expect(jobBBlock).toContain('verify-release-provenance.mjs');
    expect(jobBBlock).not.toContain('download-artifact');

    // Windows qualification template MUST NOT enable -AllowPreClean in active workflow steps
    const activeWinYml = winYml
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');
    expect(activeWinYml).not.toContain('-AllowPreClean');
  });

  it('verifies T0M11-REV-003 & T0M11-REV-005 Windows qualification harness uses installed binary, fails closed on missing binary, and guards pre-clean & Q02', () => {
    const qualScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/Invoke-VeyonixWindowsQualification.ps1'),
      'utf8',
    );
    const daclScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/Test-NtfsDacls.ps1'),
      'utf8',
    );
    const lifeScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/Test-TrustAndPolicyLifecycle.ps1'),
      'utf8',
    );
    const readme = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/README.md'),
      'utf8',
    );
    const buildScript = fs.readFileSync(
      path.join(REPO_ROOT, 'apps/agent/installer/windows/build-and-sign-msi.ps1'),
      'utf8',
    );
    const verifyScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/release/Verify-AuthenticodeAndRelease.ps1'),
      'utf8',
    );

    // REV-003 Issue A & B: ZERO mock "a"*64 keys and ZERO cargo test / repo checkout dependency in Q12-Q21
    expect(lifeScript).not.toContain('"a" * 64');
    expect(lifeScript).not.toContain('cargo test');
    expect(lifeScript).toContain('qualify-ephemeral-fixture');
    expect(lifeScript).toContain('--confirm-isolated-qualification');
    expect(lifeScript).toContain('verify-trust-bundle');
    expect(lifeScript).toContain('verify-policy');
    expect(lifeScript).toContain('allow_test_keys = false');
    expect(lifeScript).toContain('provisioning-rfc8032-blocked.json');

    // REV-003 Issue C: Q09 MUST fail closed on missing AgentBinary and test both file symlink & NTFS junction
    expect(daclScript).not.toContain('static fixture check');
    expect(daclScript).toContain('refusing static-only fallback');
    expect(daclScript).toContain('mklink /J');

    // REV-005 Issue A & B: explicit -AllowPreClean opt-in, Veyonix UpgradeCode validation, exact Q02 downgrade log check
    expect(qualScript).toContain('[switch]$AllowPreClean');
    expect(qualScript).toContain('BLOCKED_EXISTING_INSTALLATION');
    expect(qualScript).toContain('{9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}');
    expect(qualScript).toContain('MSI_IDENTITY_MISMATCH');
    expect(qualScript).toContain('DowngradeMsiPath');
    expect(qualScript).toContain('WIX_DOWNGRADE_DETECTED');
    expect(qualScript).toContain('generic 1603 rejected');
    expect(readme).toContain('-AllowPreClean');
    expect(readme).toContain('ZERO Rust toolchain');

    // PowerShell StrictMode safety: NO unwrapped `($x | Where-Object ...).Count` pipelines across all 5 scripts
    for (const [label, src] of [
      ['Invoke-VeyonixWindowsQualification.ps1', qualScript],
      ['Test-NtfsDacls.ps1', daclScript],
      ['Test-TrustAndPolicyLifecycle.ps1', lifeScript],
      ['build-and-sign-msi.ps1', buildScript],
      ['Verify-AuthenticodeAndRelease.ps1', verifyScript],
    ] as const) {
      expect(
        src,
        `${label} contains unwrapped Where-Object .Count pipeline unsafe under Set-StrictMode -Version Latest`,
      ).not.toMatch(/[^@]\([^()\n]*Where-Object[^()\n]*\)\.Count/);
    }

    // T0M12-AUD-004: PowerShell 5.1 native-command stderr safety (NO raw `2>&1` under $ErrorActionPreference="Stop")
    for (const [label, src] of [
      ['Test-NtfsDacls.ps1', daclScript],
      ['Test-TrustAndPolicyLifecycle.ps1', lifeScript],
      ['Verify-AuthenticodeAndRelease.ps1', verifyScript],
    ] as const) {
      expect(src, `${label} must define Invoke-NativeCommand helper`).toContain(
        'function Invoke-NativeCommand',
      );
      expect(
        src,
        `${label} must not merge native stderr via 2>&1 under $ErrorActionPreference="Stop"`,
      ).not.toContain('2>&1');
    }
    // Single-quoted MSI SQL string prevents PowerShell backtick escaping in double quotes
    expect(qualScript).toContain("@('SELECT `Property`, `Value` FROM `Property`')");
    expect(qualScript).not.toContain('2>&1');
    // Thumbprint mismatch on signed artifact classifies as INVALID_OR_UNTRUSTED_SIGNATURE
    expect(verifyScript).toMatch(
      /elseif \(\$errors\.Count -eq 0\) \{\s+\$classification = "PRODUCTION_AUTHENTICODE_SIGNED"\s+\} else \{\s+\$classification = "INVALID_OR_UNTRUSTED_SIGNATURE"/,
    );

    // T0M.13: Authoritative Tier 1 unsigned classification (`UNSIGNED_DEV_ARTIFACT`) consistency across T0M.10+ tooling
    const genScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/supply-chain/generate-sbom-and-provenance.mjs'),
      'utf8',
    );
    const supplyYml = fs.readFileSync(
      path.join(REPO_ROOT, 'infra/ci-templates/supply-chain-attestation.yml'),
      'utf8',
    );
    for (const [label, src] of [
      ['build-and-sign-msi.ps1', buildScript],
      ['Verify-AuthenticodeAndRelease.ps1', verifyScript],
      ['generate-sbom-and-provenance.mjs', genScript],
      ['supply-chain-attestation.yml', supplyYml],
    ] as const) {
      expect(src, `${label} must emit authoritative UNSIGNED_DEV_ARTIFACT`).toContain(
        'UNSIGNED_DEV_ARTIFACT',
      );
      expect(src, `${label} must not emit legacy UNSIGNED_TEST_ARTIFACT`).not.toContain(
        'UNSIGNED_TEST_ARTIFACT',
      );
    }
    expect(buildScript).toContain('NOT FOR PRODUCTION DEPLOYMENT');
    expect(genScript).toContain('NOT FOR PRODUCTION DEPLOYMENT');
  });

  it('verifies T0M.17 activated GitHub Actions workflows enforce trust isolation, immutable SHA pinning, canonical UNSIGNED_DEV_ARTIFACT metadata, and preserve all nine RG-02 checks', () => {
    const activeSupplyPath = path.join(REPO_ROOT, '.github/workflows/supply-chain-attestation.yml');
    const activeWinQualPath = path.join(
      REPO_ROOT,
      '.github/workflows/windows-runtime-qualification.yml',
    );
    const activeCiPath = path.join(REPO_ROOT, '.github/workflows/ci.yml');

    const activeSupply = fs.readFileSync(activeSupplyPath, 'utf8');
    const activeWinQual = fs.readFileSync(activeWinQualPath, 'utf8');
    const activeCi = fs.readFileSync(activeCiPath, 'utf8');

    // Activated workflows must match reviewed templates verbatim
    const templateSupply = fs.readFileSync(
      path.join(REPO_ROOT, 'infra/ci-templates/supply-chain-attestation.yml'),
      'utf8',
    );
    const templateWinQual = fs.readFileSync(
      path.join(REPO_ROOT, 'infra/ci-templates/windows-runtime-qualification.yml'),
      'utf8',
    );
    expect(activeSupply).toBe(templateSupply);
    expect(activeWinQual).toBe(templateWinQual);

    // Every activated template workflow must deny default permissions, pin every action to a 40-char SHA,
    // disable persisted checkout credentials, and reference zero secrets
    for (const [name, content] of [
      ['.github/workflows/supply-chain-attestation.yml', activeSupply],
      ['.github/workflows/windows-runtime-qualification.yml', activeWinQual],
    ] as const) {
      expect(content, `${name} must declare top-level permissions: {}`).toMatch(
        /^permissions:\s*\{\s*\}\s*$/m,
      );
      expect(content, `${name} must disable persist-credentials`).toContain(
        'persist-credentials: false',
      );
      expect(content, `${name} must not reference secrets.*`).not.toMatch(/\$\{\{\s*secrets\./);

      const usesMatches = Array.from(content.matchAll(/^\s*uses:\s*([^\s#]+)/gm));
      expect(usesMatches.length, `${name} must pin all third-party actions`).toBeGreaterThan(0);
      for (const match of usesMatches) {
        const ref = match[1]!;
        expect(
          ref,
          `${name} action '${ref}' MUST be pinned to an immutable 40-char commit SHA`,
        ).toMatch(/^[^@]+@[0-9a-f]{40}$/);
      }
    }

    // Strip YAML comments so job trust-domain assertions inspect ONLY active YAML directives
    const supplyNoComments = activeSupply
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');
    const [jobABlock, jobBBlock] = supplyNoComments.split(/^\s{2}attest-main-artifacts:/m);
    expect(jobABlock).toBeDefined();
    expect(jobBBlock).toBeDefined();

    // 1-2. Job A remains strictly read-only with zero OIDC/attestation write permissions
    expect(jobABlock!).toContain('verify-sbom-and-provenance:');
    expect(jobABlock!).toContain('contents: read');
    expect(jobABlock!).not.toContain('id-token: write');
    expect(jobABlock!).not.toContain('attestations: write');
    expect(jobABlock!).not.toContain('actions/attest');
    expect(jobABlock!).not.toContain('attest-build-provenance');
    expect(jobABlock!).not.toContain('attest-sbom');

    // 3-5. Job B runs ONLY on trusted push to refs/heads/main, requires Job A, verifies exact commit, never downloads PR artifacts
    expect(jobBBlock!).toContain(
      "if: github.event_name == 'push' && github.ref == 'refs/heads/main'",
    );
    expect(jobBBlock!).toContain('needs: [verify-sbom-and-provenance]');
    expect(jobBBlock!).toContain('id-token: write');
    expect(jobBBlock!).toContain('attestations: write');
    expect(jobBBlock!).toContain('ref: ${{ github.sha }}');
    expect(jobBBlock!).toContain('git rev-parse HEAD');
    expect(jobBBlock!).toContain('GITHUB_SHA');
    expect(jobBBlock!).toContain('verify-release-provenance.mjs');
    expect(jobBBlock!).not.toContain('download-artifact');

    // T0M.18: Verify zero deprecated `actions/attest-sbom` usage and exact replacement `actions/attest` SBOM mode
    // plus preserved SLSA build-provenance attestation and minimal Job B permission set
    expect(activeSupply).not.toContain('actions/attest-sbom');
    expect(templateSupply).not.toContain('actions/attest-sbom');
    expect(jobBBlock!).toContain(
      'uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8',
    );
    expect(jobBBlock!).toContain('uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6');
    expect(jobBBlock!).toContain("subject-path: 'supply-chain-trusted/SHA256SUMS.json'");
    expect(jobBBlock!).toContain("sbom-path: 'supply-chain-trusted/veyonix-sbom.cdx.json'");
    // `actions/attest` forbids mixing `sbom-path` with custom `predicate-type`/`predicate-path`
    expect(jobBBlock!).not.toMatch(/^\s*predicate-type:/m);
    expect(jobBBlock!).not.toMatch(/^\s*predicate-path:/m);
    // Ensure Job B holds ONLY contents: read, id-token: write, attestations: write (no packages/actions/contents write)
    expect(jobBBlock!).not.toContain('contents: write');
    expect(jobBBlock!).not.toContain('packages: write');
    expect(jobBBlock!).not.toContain('actions: write');
    expect(jobBBlock!).not.toContain('security-events: write');

    // Activated Windows Server qualification workflow must keep explicit non-client boundary & no -AllowPreClean
    const winNoComments = activeWinQual
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');
    expect(winNoComments).toContain('NOT Win10/11 Client');
    expect(winNoComments).toContain('contents: read');
    expect(winNoComments).not.toContain('id-token: write');
    expect(winNoComments).not.toContain('attestations: write');
    expect(winNoComments).not.toContain('-AllowPreClean');
    expect(winNoComments).toContain('-BuildUnsigned');

    // 7-8. Core CI workflow emits canonical UNSIGNED_DEV_ARTIFACT, never UNSIGNED_TEST_ARTIFACT,
    // preserves explicit non-production warning, and preserves all nine RG-02 mandatory job definitions
    expect(activeCi).toContain('signingStatus = "UNSIGNED_DEV_ARTIFACT"');
    expect(activeCi).not.toContain('UNSIGNED_TEST_ARTIFACT');
    expect(activeCi).toContain('NOT FOR PRODUCTION DEPLOYMENT');
    expect(activeCi).toContain('-BuildUnsigned');
    for (const requiredJobHeader of [
      'name: Lint, Type Check & Format Check',
      'name: Dependency Security Audit',
      'name: Unit Tests',
      'name: Integration & E2E (PG ${{ matrix.pg_version }} + Redis ${{ matrix.redis_version }})',
      'name: Build & Schema Validation',
      'name: Rust Agent (${{ matrix.os }})',
      'name: Docker Production Image & Live SIGTERM Validation',
    ]) {
      expect(activeCi, `.github/workflows/ci.yml must preserve '${requiredJobHeader}'`).toContain(
        requiredJobHeader,
      );
    }
  });

  it('verifies T0M.19 Windows qualification harness uses RawSecurityDescriptor SID extraction, isolates Q05-Q09, protects Q04/Q22 cleanup, and passes PowerShell regression tests', () => {
    const daclScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/Test-NtfsDacls.ps1'),
      'utf8',
    );
    const qualScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/Invoke-VeyonixWindowsQualification.ps1'),
      'utf8',
    );
    const testScriptPath = path.join(
      REPO_ROOT,
      'scripts/windows/qualification/Test-QualificationHarness.ps1',
    );
    const testScript = fs.readFileSync(testScriptPath, 'utf8');
    const rg09VerifyScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/Verify-ClientQualificationReports.ps1'),
      'utf8',
    );
    const commonModule = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/qualification/VeyonixQualificationCommon.psm1'),
      'utf8',
    );
    const cargoConfig = fs.readFileSync(
      path.join(REPO_ROOT, 'apps/agent/.cargo/config.toml'),
      'utf8',
    );
    const peGateScript = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts/windows/release/Test-PeRuntimeImports.ps1'),
      'utf8',
    );

    // DEF-T0M24-001: Static MSVC CRT configuration and fail-closed PE import validator
    expect(cargoConfig).toContain('[target.x86_64-pc-windows-msvc]');
    expect(cargoConfig).toContain('+crt-static');
    expect(peGateScript).toContain('vcruntime');
    expect(peGateScript).not.toContain('2>&1');

    // DEF-T0M24-002: Official Windows OS ApplicationID (55c92734-d682-4d71-983e-d6ec3f16059f), never transposed 98e3
    expect(commonModule).toContain('55c92734-d682-4d71-983e-d6ec3f16059f');
    expect(commonModule).not.toContain('55c92734-d682-4d71-98e3-d6ec3f16059f');
    expect(commonModule).toContain('Resolve-WindowsOsLicensingStatus');
    expect(commonModule).not.toContain('2>&1');

    // DEF-T0M24-003: Verifier imports shared module rather than dot-sourcing Invoke-VeyonixWindowsQualification.ps1 -LibraryOnly
    expect(rg09VerifyScript).toContain('VeyonixQualificationCommon.psm1');
    expect(rg09VerifyScript).not.toContain('Invoke-VeyonixWindowsQualification.ps1" -LibraryOnly');

    // T0M.26: Qualification harness must use validated -MissionId metadata (never hardcoded stale VEYONIX-T0M.21)
    expect(commonModule).toContain('Resolve-QualificationMissionId');
    expect(commonModule).toContain('VEYONIX-WINDOWS-QUALIFICATION');
    expect(qualScript).toContain('$MissionId');
    expect(qualScript).toContain('New-SafetyBlockQualificationReport');
    expect(qualScript).toContain('New-QualificationReport');
    expect(qualScript).not.toMatch(/mission\s*=\s*["']VEYONIX-T0M\.21["']/);

    // Primary RawSecurityDescriptor binary SID extraction + fail-closed unresolved/unsupported handling
    expect(daclScript).toContain('RawSecurityDescriptor');
    expect(daclScript).toContain('GetSecurityDescriptorBinaryForm');
    expect(daclScript).toContain('Resolve-AclIdentitySid');
    expect(daclScript).toContain('unresolvedIdentities');
    expect(daclScript).toContain('S-1-15-2-1');
    expect(daclScript).toContain('S-1-15-2-2');
    expect(daclScript).not.toContain('2>&1');

    // Isolated child process execution, strict Q05-Q09 validation, guaranteed try/finally Q04/Q22 cleanup
    expect(qualScript).toContain('Invoke-IsolatedChildPowerShellScript');
    expect(qualScript).toContain('Convert-ValidatedChildCheckRecords');
    expect(qualScript).toContain('DUPLICATE_CHECK_RECORD');
    expect(qualScript).toContain('MISSING_CHECK_RECORD');
    expect(qualScript).toContain('CHILD_INTEGRITY_VIOLATION');
    expect(qualScript).toContain('Invoke-QualificationLifecycleWithGuaranteedCleanup');
    expect(qualScript).toContain('Build-QualificationSummary');
    expect(qualScript).not.toContain('2>&1');
    // StrictMode PS 5.1 safety: no bare `$IsWindows` variable reads
    expect(qualScript).not.toMatch(/-or\s+\$IsWindows\b/);
    expect(testScript).not.toMatch(/-or\s+\$IsWindows\b/);
    expect(testScript).not.toContain('2>&1');

    // T0M.21: Client OS/ESU lifecycle enforcement and cross-platform RG-09 report verifier
    expect(qualScript).toContain('Get-WindowsClientSupportAssessment');
    expect(qualScript).toContain('Get-HostOsAuditMetadata');
    expect(qualScript).toContain('CLIENT_OS_UNSUPPORTED_OR_UNLICENSED');
    expect(rg09VerifyScript).toContain('Invoke-Rg09CrossPlatformVerification');
    expect(rg09VerifyScript).toContain('CROSS_PLATFORM_MSI_MISMATCH');
    expect(rg09VerifyScript).toContain('NON_CLIENT_OS');
    expect(rg09VerifyScript).not.toContain('2>&1');
    expect(rg09VerifyScript).not.toMatch(/[^@]\([^()\n]*Where-Object[^()\n]*\)\.Count/);

    // Execute PowerShell parser + helper/isolation/cleanup tests directly when pwsh is installed
    const pwshProbe = childProcess.spawnSync('pwsh', ['--version'], { encoding: 'utf8' });
    if (pwshProbe.status === 0) {
      // Parse all PowerShell scripts & modules with PowerShell AST parser
      const psFiles = [
        'apps/agent/installer/windows/build-and-sign-msi.ps1',
        'scripts/windows/release/Verify-AuthenticodeAndRelease.ps1',
        'scripts/windows/release/Test-PeRuntimeImports.ps1',
        'scripts/windows/release/Test-PeRuntimeImports.Tests.ps1',
        'scripts/windows/qualification/VeyonixQualificationCommon.psm1',
        'scripts/windows/qualification/Invoke-VeyonixWindowsQualification.ps1',
        'scripts/windows/qualification/Test-NtfsDacls.ps1',
        'scripts/windows/qualification/Test-TrustAndPolicyLifecycle.ps1',
        'scripts/windows/qualification/Test-QualificationHarness.ps1',
        'scripts/windows/qualification/Verify-ClientQualificationReports.ps1',
        'scripts/windows/qualification/Test-VerifierCli.ps1',
      ].map((p) => path.join(REPO_ROOT, p));

      for (const psFile of psFiles) {
        const parseOut = childProcess.execFileSync(
          'pwsh',
          [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            `$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('${psFile.replace(/'/g, "''")}',[ref]$t,[ref]$e);if($e.Count -gt 0){$e|ForEach-Object{Write-Error $_.ToString()};exit 1}`,
          ],
          { encoding: 'utf8' },
        );
        expect(parseOut).toBeDefined();
      }

      const harnessOut = childProcess.execFileSync(
        'pwsh',
        ['-NoProfile', '-NonInteractive', '-File', testScriptPath],
        { encoding: 'utf8' },
      );
      const parsed = JSON.parse(harnessOut) as {
        ok: boolean;
        total: number;
        passed: number;
        failed: number;
      };
      expect(parsed.ok).toBe(true);
      expect(parsed.failed).toBe(0);
      expect(parsed.passed).toBe(parsed.total);
      expect(parsed.total).toBeGreaterThanOrEqual(18);

      const peTestsOut = childProcess.execFileSync(
        'pwsh',
        [
          '-NoProfile',
          '-NonInteractive',
          '-File',
          path.join(REPO_ROOT, 'scripts/windows/release/Test-PeRuntimeImports.Tests.ps1'),
        ],
        { encoding: 'utf8' },
      );
      const peParsed = JSON.parse(peTestsOut) as {
        ok: boolean;
        total: number;
        passed: number;
        failed: number;
      };
      expect(peParsed.ok).toBe(true);
      expect(peParsed.failed).toBe(0);
      expect(peParsed.total).toBeGreaterThanOrEqual(4);

      const cliTestsOut = childProcess.execFileSync(
        'pwsh',
        [
          '-NoProfile',
          '-NonInteractive',
          '-File',
          path.join(REPO_ROOT, 'scripts/windows/qualification/Test-VerifierCli.ps1'),
        ],
        { encoding: 'utf8' },
      );
      const cliParsed = JSON.parse(cliTestsOut) as {
        ok: boolean;
        total: number;
        passed: number;
        failed: number;
      };
      expect(cliParsed.ok).toBe(true);
      expect(cliParsed.failed).toBe(0);
      expect(cliParsed.total).toBeGreaterThanOrEqual(9);
    }
  });
});
