import { describe, it, expect, vi, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../../../..');
const SCRIPT_PATH = path.join(REPO_ROOT, 'scripts', 'prepare-husky.cjs');

const require = createRequire(import.meta.url);

interface PrepareHuskyModule {
  SKIP_ENV_VAR: string;
  resolveHuskyExecutable: (repoRoot: string, platform?: string) => string;
  quoteForWindowsCmd: (value: string) => string;
  buildSpawnSpec: (
    huskyBin: string,
    args?: string[],
    options?: { platform?: string; env?: NodeJS.ProcessEnv; cwd?: string },
  ) => {
    command: string;
    args: string[];
    spawnOptions: {
      cwd: string;
      env: NodeJS.ProcessEnv;
      stdio: string;
      shell: boolean;
      windowsVerbatimArguments?: boolean;
    };
  };
  runPrepareHusky: (options?: {
    env?: NodeJS.ProcessEnv;
    platform?: string;
    repoRoot?: string;
    args?: string[];
    stdout?: { write: (chunk: string) => void };
    stderr?: { write: (chunk: string) => void };
    spawnSync?: typeof spawnSync;
    existsSync?: (p: string) => boolean;
  }) => number;
}

const prepareHusky = require(SCRIPT_PATH) as PrepareHuskyModule;

function createBufferWriter() {
  let buffer = '';
  return {
    write(chunk: string) {
      buffer += chunk;
    },
    read() {
      return buffer;
    },
  };
}

describe('Tier 0M.6.5 — Production-Safe Husky Prepare Helper', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    vi.restoreAllMocks();
    for (const dir of tempDirs.splice(0, tempDirs.length)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  describe('Skip behavior (VEYONIX_SKIP_HUSKY_INSTALL)', () => {
    it('exits 0 with an explicit skip message and does not spawn Husky when VEYONIX_SKIP_HUSKY_INSTALL=1', () => {
      const stdout = createBufferWriter();
      const stderr = createBufferWriter();
      const spawnMock = vi.fn();
      const existsMock = vi.fn().mockReturnValue(false);

      const exitCode = prepareHusky.runPrepareHusky({
        env: { VEYONIX_SKIP_HUSKY_INSTALL: '1' },
        platform: 'linux',
        repoRoot: '/nonexistent/repo',
        args: [],
        stdout,
        stderr,
        spawnSync: spawnMock as unknown as typeof spawnSync,
        existsSync: existsMock,
      });

      expect(exitCode).toBe(0);
      expect(spawnMock).not.toHaveBeenCalled();
      expect(existsMock).not.toHaveBeenCalled();
      expect(stdout.read()).toContain('Skipping Husky Git hook installation');
      expect(stdout.read()).toContain('VEYONIX_SKIP_HUSKY_INSTALL=1');
      expect(stderr.read()).toBe('');
    });

    it.each([undefined, '', '0', 'false', 'true', 'yes'])(
      'does NOT skip Husky when VEYONIX_SKIP_HUSKY_INSTALL=%s',
      (value) => {
        const stdout = createBufferWriter();
        const stderr = createBufferWriter();
        const env: NodeJS.ProcessEnv =
          value === undefined ? {} : { VEYONIX_SKIP_HUSKY_INSTALL: value };
        const spawnMock = vi.fn().mockReturnValue({ status: 0, error: undefined, signal: null });

        const exitCode = prepareHusky.runPrepareHusky({
          env,
          platform: 'linux',
          repoRoot: '/workspace/veyonix',
          args: [],
          stdout,
          stderr,
          spawnSync: spawnMock as unknown as typeof spawnSync,
          existsSync: () => true,
        });

        expect(exitCode).toBe(0);
        expect(spawnMock).toHaveBeenCalledTimes(1);
        expect(stdout.read()).toBe('');
      },
    );
  });

  describe('Platform-aware executable resolution & invocation', () => {
    it('invokes node_modules/.bin/husky directly with shell=false on Linux/POSIX', () => {
      const stdout = createBufferWriter();
      const stderr = createBufferWriter();
      const spawnMock = vi.fn().mockReturnValue({ status: 0, error: undefined, signal: null });

      const exitCode = prepareHusky.runPrepareHusky({
        env: {},
        platform: 'linux',
        repoRoot: '/srv/veyonix',
        args: ['.husky'],
        stdout,
        stderr,
        spawnSync: spawnMock as unknown as typeof spawnSync,
        existsSync: () => true,
      });

      expect(exitCode).toBe(0);
      expect(spawnMock).toHaveBeenCalledWith(
        path.join('/srv/veyonix', 'node_modules', '.bin', 'husky'),
        ['.husky'],
        expect.objectContaining({
          cwd: '/srv/veyonix',
          stdio: 'inherit',
          shell: false,
        }),
      );
    });

    it('invokes node_modules/.bin/husky.cmd via Windows ComSpec (/d /s /c) without shell=true', () => {
      const huskyCmd = prepareHusky.resolveHuskyExecutable('C:\\Users\\Dev User\\Veyonix', 'win32');
      expect(huskyCmd.endsWith(path.join('node_modules', '.bin', 'husky.cmd'))).toBe(true);

      const spec = prepareHusky.buildSpawnSpec(huskyCmd, ['.husky'], {
        platform: 'win32',
        env: { ComSpec: 'C:\\Windows\\System32\\cmd.exe' },
        cwd: 'C:\\Users\\Dev User\\Veyonix',
      });

      expect(spec.command).toBe('C:\\Windows\\System32\\cmd.exe');
      expect(spec.args[0]).toBe('/d');
      expect(spec.args[1]).toBe('/s');
      expect(spec.args[2]).toBe('/c');
      expect(spec.args[3]).toContain('husky.cmd');
      expect(spec.args[3]).toContain('".husky"');
      expect(spec.spawnOptions.shell).toBe(false);
      expect(spec.spawnOptions.windowsVerbatimArguments).toBe(true);
    });
  });

  describe('Failure propagation (no silent suppression)', () => {
    it('returns exit code 1 with diagnostic error when Husky binary is missing without skip flag', () => {
      const stdout = createBufferWriter();
      const stderr = createBufferWriter();
      const spawnMock = vi.fn();

      const exitCode = prepareHusky.runPrepareHusky({
        env: {},
        platform: 'linux',
        repoRoot: '/workspace/veyonix',
        args: [],
        stdout,
        stderr,
        spawnSync: spawnMock as unknown as typeof spawnSync,
        existsSync: () => false,
      });

      expect(exitCode).toBe(1);
      expect(spawnMock).not.toHaveBeenCalled();
      expect(stderr.read()).toContain('Husky executable not found');
      expect(stderr.read()).toContain('VEYONIX_SKIP_HUSKY_INSTALL=1');
    });

    it('propagates exact non-zero exit codes from Husky', () => {
      const stdout = createBufferWriter();
      const stderr = createBufferWriter();
      const spawnMock = vi.fn().mockReturnValue({ status: 127, error: undefined, signal: null });

      const exitCode = prepareHusky.runPrepareHusky({
        env: {},
        platform: 'linux',
        repoRoot: '/workspace/veyonix',
        args: [],
        stdout,
        stderr,
        spawnSync: spawnMock as unknown as typeof spawnSync,
        existsSync: () => true,
      });

      expect(exitCode).toBe(127);
    });

    it('returns exit code 1 when spawning Husky throws an OS error or terminates by signal', () => {
      const stderrErr = createBufferWriter();
      const errCode = prepareHusky.runPrepareHusky({
        env: {},
        platform: 'linux',
        repoRoot: '/workspace/veyonix',
        args: [],
        stdout: createBufferWriter(),
        stderr: stderrErr,
        spawnSync: vi.fn().mockReturnValue({
          status: null,
          error: new Error('EACCES'),
          signal: null,
        }) as unknown as typeof spawnSync,
        existsSync: () => true,
      });
      expect(errCode).toBe(1);
      expect(stderrErr.read()).toContain('EACCES');

      const stderrSig = createBufferWriter();
      const sigCode = prepareHusky.runPrepareHusky({
        env: {},
        platform: 'linux',
        repoRoot: '/workspace/veyonix',
        args: [],
        stdout: createBufferWriter(),
        stderr: stderrSig,
        spawnSync: vi.fn().mockReturnValue({
          status: null,
          error: undefined,
          signal: 'SIGTERM',
        }) as unknown as typeof spawnSync,
        existsSync: () => true,
      });
      expect(sigCode).toBe(1);
      expect(stderrSig.read()).toContain('SIGTERM');
    });
  });

  describe('Real Node CLI subprocess execution', () => {
    it('executes scripts/prepare-husky.cjs cleanly in skip mode, dev stub mode, failure mode, and missing-binary mode', () => {
      // 1. Skip mode on actual script
      const skipRes = spawnSync(process.execPath, [SCRIPT_PATH], {
        cwd: REPO_ROOT,
        env: { ...process.env, VEYONIX_SKIP_HUSKY_INSTALL: '1' },
        encoding: 'utf8',
      });
      expect(skipRes.status).toBe(0);
      expect(skipRes.stdout).toContain('Skipping Husky Git hook installation');

      // Prepare disposable workspace containing copy of scripts/prepare-husky.cjs
      const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'veyonix-prepare-husky-'));
      tempDirs.push(tmpRoot);
      const tmpScripts = path.join(tmpRoot, 'scripts');
      fs.mkdirSync(tmpScripts, { recursive: true });
      const tmpScriptPath = path.join(tmpScripts, 'prepare-husky.cjs');
      fs.copyFileSync(SCRIPT_PATH, tmpScriptPath);

      const cleanEnv: NodeJS.ProcessEnv = { ...process.env };
      delete cleanEnv.VEYONIX_SKIP_HUSKY_INSTALL;

      // 2. Missing husky binary fails closed
      const missingRes = spawnSync(process.execPath, [tmpScriptPath], {
        cwd: tmpRoot,
        env: cleanEnv,
        encoding: 'utf8',
      });
      expect(missingRes.status).toBe(1);
      expect(missingRes.stderr).toContain('Husky executable not found');

      // 3. Executable husky binary returning 0 succeeds
      const binDir = path.join(tmpRoot, 'node_modules', '.bin');
      fs.mkdirSync(binDir, { recursive: true });
      const fakeHusky = path.join(binDir, process.platform === 'win32' ? 'husky.cmd' : 'husky');
      if (process.platform === 'win32') {
        fs.writeFileSync(fakeHusky, '@echo off\r\necho fake-husky-ok\r\nexit /b 0\r\n');
      } else {
        fs.writeFileSync(fakeHusky, '#!/bin/sh\necho "fake-husky-ok"\nexit 0\n', { mode: 0o755 });
      }

      const okRes = spawnSync(process.execPath, [tmpScriptPath], {
        cwd: tmpRoot,
        env: cleanEnv,
        encoding: 'utf8',
      });
      expect(okRes.status).toBe(0);
      expect(okRes.stdout).toContain('fake-husky-ok');

      // 4. Failing husky binary propagates exact non-zero exit code
      if (process.platform === 'win32') {
        fs.writeFileSync(fakeHusky, '@echo off\r\necho fake-husky-fail 1>&2\r\nexit /b 42\r\n');
      } else {
        fs.writeFileSync(fakeHusky, '#!/bin/sh\necho "fake-husky-fail" >&2\nexit 42\n', {
          mode: 0o755,
        });
      }

      const failRes = spawnSync(process.execPath, [tmpScriptPath], {
        cwd: tmpRoot,
        env: cleanEnv,
        encoding: 'utf8',
      });
      expect(failRes.status).toBe(42);
      expect(failRes.stderr).toContain('fake-husky-fail');
    });
  });

  describe('Repository & Dockerfile wiring invariants', () => {
    it('wires root package.json prepare to node scripts/prepare-husky.cjs and keeps husky in devDependencies only', () => {
      const rootPkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
        scripts?: Record<string, string>;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };

      expect(rootPkg.scripts?.prepare).toBe('node scripts/prepare-husky.cjs');
      expect(rootPkg.dependencies?.husky).toBeUndefined();
      expect(rootPkg.devDependencies?.husky).toBeDefined();
    });

    it('copies scripts/prepare-husky.cjs in Dockerfile deps & prod-deps stages and skips Husky only during prod install without --ignore-scripts', () => {
      const dockerfile = fs.readFileSync(
        path.join(REPO_ROOT, 'apps', 'backend', 'Dockerfile'),
        'utf8',
      );

      expect(dockerfile).not.toContain('--ignore-scripts');

      const copyMatches =
        dockerfile.match(/COPY scripts\/prepare-husky\.cjs \.\/scripts\/prepare-husky\.cjs/g) ?? [];
      expect(copyMatches.length).toBeGreaterThanOrEqual(2);

      expect(dockerfile).toContain(
        'RUN VEYONIX_SKIP_HUSKY_INSTALL=1 pnpm install --prod --frozen-lockfile --filter-prod=@veyonix/backend...',
      );
    });
  });
});
