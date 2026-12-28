#!/usr/bin/env node
/**
 * Veyonix Supply-Chain Integrity Generator (Mission VEYONIX-T0M.10 — DEF-029)
 *
 * Zero-external-dependency Node 22 tool that deterministically generates:
 * 1. CycloneDX 1.5 JSON SBOM (`veyonix-sbom.cdx.json`) from pinned `pnpm-lock.yaml`
 *    and `apps/agent/Cargo.lock`.
 * 2. Canonical SHA-256 artifact manifest (`SHA256SUMS.json`).
 * 3. SLSA Provenance v1.0 (`in-toto` Statement `veyonix-provenance.intoto.jsonl`)
 *    binding source commit, workflow run metadata, build environment, lockfile digests,
 *    artifact digests, and explicit signing state.
 *
 * Usage:
 *   node scripts/supply-chain/generate-sbom-and-provenance.mjs \
 *     --out-dir <dir> \
 *     [--artifact <path>]... \
 *     [--signing-state UNSIGNED_DEV_ARTIFACT|SELF_SIGNED_TEST_ARTIFACT|PRODUCTION_SIGNED]
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as childProcess from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../..');

function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function safeExec(cmd) {
  try {
    return childProcess
      .execSync(cmd, { cwd: REPO_ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
      .trim();
  } catch {
    return 'unknown';
  }
}

/**
 * Deterministic parser for pnpm-lock.yaml v9 `packages:` section.
 */
function parsePnpmLock(lockContent) {
  const components = new Map();
  const lines = lockContent.split(/\r?\n/);
  let inPackages = false;
  let currentKey = null;

  for (const line of lines) {
    if (/^packages:\s*$/.test(line)) {
      inPackages = true;
      continue;
    }
    if (inPackages && /^[a-zA-Z0-9_-]+:/.test(line)) {
      inPackages = false;
      currentKey = null;
      continue;
    }
    if (!inPackages) continue;

    // Package header: "  '@scope/name@1.2.3':" or "  name@1.2.3:"
    const pkgMatch = line.match(/^  '?(@?[^@':\s]+@[^':\s(]+)(?:\([^']*\))?'?:\s*$/);
    if (pkgMatch) {
      const spec = pkgMatch[1];
      const atIdx = spec.lastIndexOf('@');
      if (atIdx > 0) {
        const name = spec.slice(0, atIdx);
        const version = spec.slice(atIdx + 1);
        const purl = name.startsWith('@')
          ? `pkg:npm/${name.replace('@', '%40')}@${version}`
          : `pkg:npm/${name}@${version}`;
        currentKey = purl;
        if (!components.has(purl)) {
          components.set(purl, {
            type: 'library',
            name,
            version,
            purl,
            ecosystem: 'npm',
            hashes: [],
          });
        }
      }
      continue;
    }

    const integrityMatch = line.match(/integrity:\s*(sha512|sha256)-([A-Za-z0-9+/=]+)/);
    if (integrityMatch && currentKey && components.has(currentKey)) {
      const alg = integrityMatch[1] === 'sha512' ? 'SHA-512' : 'SHA-256';
      const hex = Buffer.from(integrityMatch[2], 'base64').toString('hex');
      const entry = components.get(currentKey);
      if (!entry.hashes.some((h) => h.alg === alg)) {
        entry.hashes.push({ alg, content: hex });
      }
    }
  }

  return Array.from(components.values()).sort((a, b) => a.purl.localeCompare(b.purl));
}

/**
 * Deterministic parser for Cargo.lock `[[package]]` blocks.
 */
function parseCargoLock(lockContent) {
  const components = new Map();
  const blocks = lockContent.split(/^\[\[package\]\]\s*$/m).slice(1);
  for (const block of blocks) {
    const nameMatch = block.match(/^name\s*=\s*"([^"]+)"/m);
    const verMatch = block.match(/^version\s*=\s*"([^"]+)"/m);
    const checksumMatch = block.match(/^checksum\s*=\s*"([0-9a-fA-F]{64})"/m);
    if (!nameMatch || !verMatch) continue;
    const name = nameMatch[1];
    const version = verMatch[1];
    const purl = `pkg:cargo/${name}@${version}`;
    if (!components.has(purl)) {
      components.set(purl, {
        type: 'library',
        name,
        version,
        purl,
        ecosystem: 'cargo',
        hashes: checksumMatch ? [{ alg: 'SHA-256', content: checksumMatch[1].toLowerCase() }] : [],
      });
    }
  }
  return Array.from(components.values()).sort((a, b) => a.purl.localeCompare(b.purl));
}

function parseArgs(argv) {
  const out = {
    outDir: null,
    artifacts: [],
    signingState: 'UNSIGNED_DEV_ARTIFACT',
  };
  for (let i = 2; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--out-dir') {
      out.outDir = argv[++i];
    } else if (arg === '--artifact') {
      out.artifacts.push(argv[++i]);
    } else if (arg === '--signing-state') {
      out.signingState = argv[++i];
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!out.outDir) {
    throw new Error('--out-dir is required');
  }
  const allowedStates = new Set([
    'UNSIGNED_DEV_ARTIFACT',
    'SELF_SIGNED_TEST_ARTIFACT',
    'PRODUCTION_SIGNED',
  ]);
  if (!allowedStates.has(out.signingState)) {
    throw new Error(`Invalid --signing-state '${out.signingState}'`);
  }
  return out;
}

function main() {
  const args = parseArgs(process.argv);
  const outDir = path.resolve(args.outDir);
  fs.mkdirSync(outDir, { recursive: true });

  const pnpmLockPath = path.join(REPO_ROOT, 'pnpm-lock.yaml');
  const cargoLockPath = path.join(REPO_ROOT, 'apps/agent/Cargo.lock');
  if (!fs.existsSync(pnpmLockPath)) throw new Error('pnpm-lock.yaml missing');
  if (!fs.existsSync(cargoLockPath)) throw new Error('apps/agent/Cargo.lock missing');

  const pnpmLockSha = sha256File(pnpmLockPath);
  const cargoLockSha = sha256File(cargoLockPath);
  const npmComponents = parsePnpmLock(fs.readFileSync(pnpmLockPath, 'utf8'));
  const cargoComponents = parseCargoLock(fs.readFileSync(cargoLockPath, 'utf8'));
  const allComponents = [...npmComponents, ...cargoComponents].map((c) => ({
    type: c.type,
    name: c.name,
    version: c.version,
    purl: c.purl,
    ...(c.hashes.length > 0 ? { hashes: c.hashes } : {}),
    properties: [{ name: 'veyonix:ecosystem', value: c.ecosystem }],
  }));

  const gitCommit = process.env['GITHUB_SHA'] || safeExec('git rev-parse HEAD');
  const gitBranch = process.env['GITHUB_REF_NAME'] || safeExec('git branch --show-current');
  const gitRepo = process.env['GITHUB_REPOSITORY'] || 'RevolveVaed/Veyonix';
  const workflowRunId = process.env['GITHUB_RUN_ID'] || null;
  const workflowRunUrl =
    workflowRunId && process.env['GITHUB_SERVER_URL']
      ? `${process.env['GITHUB_SERVER_URL']}/${gitRepo}/actions/runs/${workflowRunId}`
      : null;
  const generatedAt = new Date().toISOString();

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: generatedAt,
      tools: [
        {
          vendor: 'Veyonix Engineering',
          name: 'veyonix-supply-chain-generator',
          version: '1.0.0',
        },
      ],
      component: {
        type: 'application',
        name: 'veyonix-platform',
        version: '0.1.0',
        properties: [
          { name: 'veyonix:gitCommit', value: gitCommit },
          { name: 'veyonix:gitRepository', value: gitRepo },
          { name: 'veyonix:pnpmLockSha256', value: pnpmLockSha },
          { name: 'veyonix:cargoLockSha256', value: cargoLockSha },
          { name: 'veyonix:signingState', value: args.signingState },
        ],
      },
    },
    components: allComponents,
  };

  const sbomPath = path.join(outDir, 'veyonix-sbom.cdx.json');
  fs.writeFileSync(sbomPath, `${JSON.stringify(sbom, null, 2)}\n`, 'utf8');
  const sbomSha = sha256File(sbomPath);

  const manifestEntries = [
    {
      name: 'pnpm-lock.yaml',
      role: 'lockfile',
      sizeBytes: fs.statSync(pnpmLockPath).size,
      sha256: pnpmLockSha,
    },
    {
      name: 'apps/agent/Cargo.lock',
      role: 'lockfile',
      sizeBytes: fs.statSync(cargoLockPath).size,
      sha256: cargoLockSha,
    },
    {
      name: 'veyonix-sbom.cdx.json',
      role: 'sbom',
      sizeBytes: fs.statSync(sbomPath).size,
      sha256: sbomSha,
    },
  ];

  for (const art of args.artifacts) {
    const resolved = path.resolve(art);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Artifact not found: ${resolved}`);
    }
    manifestEntries.push({
      name: path.basename(resolved),
      role: 'release-artifact',
      sizeBytes: fs.statSync(resolved).size,
      sha256: sha256File(resolved),
    });
  }

  const shaManifest = {
    schemaVersion: '1.0.0',
    generatedAt,
    repository: gitRepo,
    gitCommit,
    gitBranch,
    signingState: args.signingState,
    releaseClassification:
      args.signingState === 'PRODUCTION_SIGNED'
        ? 'PRODUCTION_CANDIDATE_REQUIRES_VERIFICATION'
        : 'NOT FOR PRODUCTION DEPLOYMENT',
    artifacts: manifestEntries,
  };

  const manifestPath = path.join(outDir, 'SHA256SUMS.json');
  fs.writeFileSync(manifestPath, `${JSON.stringify(shaManifest, null, 2)}\n`, 'utf8');

  const provenanceStatement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: manifestEntries.map((e) => ({
      name: e.name,
      digest: { sha256: e.sha256 },
    })),
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: {
      buildDefinition: {
        buildType: 'https://veyonix.dev/build/release-qualification/v1',
        externalParameters: {
          repository: `https://github.com/${gitRepo}`,
          ref: gitBranch,
          signingState: args.signingState,
        },
        resolvedDependencies: [
          { uri: `git+https://github.com/${gitRepo}@${gitCommit}`, digest: { gitCommit } },
          { uri: 'file://pnpm-lock.yaml', digest: { sha256: pnpmLockSha } },
          { uri: 'file://apps/agent/Cargo.lock', digest: { sha256: cargoLockSha } },
        ],
      },
      runDetails: {
        builder: {
          id: workflowRunUrl || 'local-developer-workstation',
        },
        metadata: {
          invocationId: workflowRunId || `local-${crypto.randomUUID()}`,
          startedOn: generatedAt,
          finishedOn: new Date().toISOString(),
        },
        byproducts: [
          {
            name: 'veyonix-sbom.cdx.json',
            mediaType: 'application/vnd.cyclonedx+json',
            digest: { sha256: sbomSha },
          },
          {
            name: 'toolchain-versions',
            content: {
              node: process.version,
              platform: process.platform,
              arch: process.arch,
              pnpm: safeExec('pnpm --version'),
              rustc: safeExec('rustc --version'),
            },
          },
        ],
      },
    },
  };

  const provenancePath = path.join(outDir, 'veyonix-provenance.intoto.json');
  fs.writeFileSync(provenancePath, `${JSON.stringify(provenanceStatement, null, 2)}\n`, 'utf8');

  console.log(
    JSON.stringify({
      ok: true,
      sbomPath,
      manifestPath,
      provenancePath,
      npmComponentCount: npmComponents.length,
      cargoComponentCount: cargoComponents.length,
      totalComponents: allComponents.length,
      signingState: args.signingState,
      gitCommit,
    }),
  );
}

main();
