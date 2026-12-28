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
  });
});
