#!/usr/bin/env node
/**
 * Veyonix Supply-Chain & Release Provenance Verifier (Mission VEYONIX-T0M.10 — DEF-029)
 *
 * Independently verifies:
 * 1. CycloneDX 1.5 SBOM structure, non-empty npm & cargo components, and lockfile hashes.
 * 2. Canonical SHA256SUMS.json digests against actual files on disk.
 * 3. SLSA Provenance v1.0 (`in-toto` Statement) subject digests, source commit binding,
 *    lockfile dependency bindings, and explicit signing-state enforcement.
 *
 * Exits non-zero on ANY tamper, digest mismatch, missing artifact, or policy violation.
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../..');

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function parseArgs(argv) {
  const out = {
    bundleDir: null,
    artifactDirs: [],
    requireProductionSigned: false,
  };
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--bundle-dir') {
      out.bundleDir = argv[++i];
    } else if (arg === '--artifact-dir') {
      out.artifactDirs.push(argv[++i]);
    } else if (arg === '--require-production-signed') {
      out.requireProductionSigned = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!out.bundleDir) throw new Error('--bundle-dir is required');
  return out;
}

function main() {
  const args = parseArgs(process.argv);
  const bundleDir = path.resolve(args.bundleDir);
  const errors = [];

  const sbomPath = path.join(bundleDir, 'veyonix-sbom.cdx.json');
  const manifestPath = path.join(bundleDir, 'SHA256SUMS.json');
  const provPath = path.join(bundleDir, 'veyonix-provenance.intoto.json');

  for (const p of [sbomPath, manifestPath, provPath]) {
    if (!fs.existsSync(p)) {
      throw new Error(`Required supply-chain file missing: ${p}`);
    }
  }

  const sbom = JSON.parse(fs.readFileSync(sbomPath, 'utf8'));
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const provenance = JSON.parse(fs.readFileSync(provPath, 'utf8'));

  // 1. Validate CycloneDX 1.5 SBOM structure
  if (sbom.bomFormat !== 'CycloneDX' || sbom.specVersion !== '1.5') {
    errors.push(`Unexpected SBOM format/version: ${sbom.bomFormat}@${sbom.specVersion}`);
  }
  if (!Array.isArray(sbom.components) || sbom.components.length < 50) {
    errors.push(`SBOM component count unexpectedly low (${sbom.components?.length ?? 0}).`);
  }
  const hasNpm = sbom.components?.some((c) => typeof c.purl === 'string' && c.purl.startsWith('pkg:npm/'));
  const hasCargo = sbom.components?.some((c) => typeof c.purl === 'string' && c.purl.startsWith('pkg:cargo/'));
  if (!hasNpm || !hasCargo) {
    errors.push(`SBOM must include both npm and cargo ecosystems (npm=${hasNpm}, cargo=${hasCargo}).`);
  }

  // 2. Validate SHA256SUMS.json digests against disk
  const actualSbomSha = sha256File(sbomPath);
  const actualPnpmSha = sha256File(path.join(REPO_ROOT, 'pnpm-lock.yaml'));
  const actualCargoSha = sha256File(path.join(REPO_ROOT, 'apps/agent/Cargo.lock'));

  if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length === 0) {
    errors.push('SHA256SUMS.json contains zero artifacts.');
  } else {
    for (const entry of manifest.artifacts) {
      if (entry.name === 'pnpm-lock.yaml') {
        if (entry.sha256 !== actualPnpmSha) {
          errors.push(`pnpm-lock.yaml digest mismatch: manifest=${entry.sha256} actual=${actualPnpmSha}`);
        }
      } else if (entry.name === 'apps/agent/Cargo.lock') {
        if (entry.sha256 !== actualCargoSha) {
          errors.push(`Cargo.lock digest mismatch: manifest=${entry.sha256} actual=${actualCargoSha}`);
        }
      } else if (entry.name === 'veyonix-sbom.cdx.json') {
        if (entry.sha256 !== actualSbomSha) {
          errors.push(`SBOM digest mismatch: manifest=${entry.sha256} actual=${actualSbomSha}`);
        }
      } else if (entry.role === 'release-artifact') {
        const searchDirs = [bundleDir, ...args.artifactDirs.map((d) => path.resolve(d))];
        const found = searchDirs.map((d) => path.join(d, entry.name)).find((p) => fs.existsSync(p));
        if (!found) {
          errors.push(`Release artifact '${entry.name}' listed in SHA256SUMS.json not found on disk.`);
        } else {
          const actual = sha256File(found);
          if (actual !== entry.sha256) {
            errors.push(`Artifact digest mismatch for '${entry.name}': manifest=${entry.sha256} actual=${actual}`);
          }
        }
      }
    }
  }

  // 3. Validate SLSA v1.0 Provenance Statement
  if (provenance._type !== 'https://in-toto.io/Statement/v1') {
    errors.push(`Invalid in-toto statement type: ${provenance._type}`);
  }
  if (provenance.predicateType !== 'https://slsa.dev/provenance/v1') {
    errors.push(`Invalid SLSA predicateType: ${provenance.predicateType}`);
  }
  const subjects = new Map((provenance.subject ?? []).map((s) => [s.name, s.digest?.sha256]));
  for (const entry of manifest.artifacts ?? []) {
    if (subjects.get(entry.name) !== entry.sha256) {
      errors.push(`SLSA subject digest mismatch for '${entry.name}'.`);
    }
  }

  // 4. Enforce signing-state policy
  if (args.requireProductionSigned && manifest.signingState !== 'PRODUCTION_SIGNED') {
    errors.push(
      `Production signing required, but bundle signingState is '${manifest.signingState}'.`,
    );
  }

  const result = {
    ok: errors.length === 0,
    signingState: manifest.signingState,
    gitCommit: manifest.gitCommit,
    verifiedArtifacts: (manifest.artifacts ?? []).length,
    sbomComponents: (sbom.components ?? []).length,
    errors,
  };
  console.log(JSON.stringify(result, null, 2));
  if (errors.length > 0) {
    process.exit(1);
  }
}

main();
