'use strict';

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const SKIP_ENV_VAR = 'VEYONIX_SKIP_HUSKY_INSTALL';

/**
 * Resolves the platform-specific local Husky CLI executable path.
 * Uses `husky.cmd` on Windows and `husky` on POSIX platforms.
 */
function resolveHuskyExecutable(repoRoot, platform = process.platform) {
  const executableName = platform === 'win32' ? 'husky.cmd' : 'husky';
  return path.join(repoRoot, 'node_modules', '.bin', executableName);
}

/**
 * Quotes an argument for Windows cmd.exe `/d /s /c "..."` invocation so paths
 * containing spaces execute reliably on Node.js 22+ (where spawning `.cmd`
 * directly with `shell: false` throws EINVAL).
 */
function quoteForWindowsCmd(value) {
  return `"${String(value).replace(/"/g, '""')}"`;
}

/**
 * Builds the platform-aware spawn specification for invoking Husky.
 */
function buildSpawnSpec(huskyBin, args = [], options = {}) {
  const platform = options.platform || process.platform;
  const env = options.env || process.env;
  const cwd = options.cwd || path.resolve(__dirname, '..');

  if (platform === 'win32') {
    const comspec = env.ComSpec || env.COMSPEC || 'cmd.exe';
    const commandLine = [huskyBin, ...args].map(quoteForWindowsCmd).join(' ');
    return {
      command: comspec,
      args: ['/d', '/s', '/c', `"${commandLine}"`],
      spawnOptions: {
        cwd,
        env,
        stdio: 'inherit',
        shell: false,
        windowsVerbatimArguments: true,
      },
    };
  }

  return {
    command: huskyBin,
    args,
    spawnOptions: {
      cwd,
      env,
      stdio: 'inherit',
      shell: false,
    },
  };
}

/**
 * Executes the Veyonix prepare hook.
 * Returns a numeric process exit code without calling `process.exit` directly,
 * allowing both CLI usage and unit testing.
 */
function runPrepareHusky(options = {}) {
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  const repoRoot = options.repoRoot || path.resolve(__dirname, '..');
  const args = options.args || process.argv.slice(2);
  const stdout = options.stdout || process.stdout;
  const stderr = options.stderr || process.stderr;
  const spawn = options.spawnSync || spawnSync;
  const existsSync = options.existsSync || fs.existsSync;

  if (env[SKIP_ENV_VAR] === '1') {
    stdout.write(`[prepare-husky] Skipping Husky Git hook installation (${SKIP_ENV_VAR}=1).\n`);
    return 0;
  }

  const huskyBin = resolveHuskyExecutable(repoRoot, platform);
  if (!existsSync(huskyBin)) {
    stderr.write(
      `[prepare-husky] Husky executable not found at ${huskyBin}. ` +
        `Run a normal development install (\`pnpm install --frozen-lockfile\`) ` +
        `or set ${SKIP_ENV_VAR}=1 for production-only installs.\n`,
    );
    return 1;
  }

  const spec = buildSpawnSpec(huskyBin, args, { platform, env, cwd: repoRoot });
  const result = spawn(spec.command, spec.args, spec.spawnOptions);

  if (result.error) {
    stderr.write(
      `[prepare-husky] Failed to execute Husky (${huskyBin}): ${result.error.message}\n`,
    );
    return 1;
  }

  if (result.signal) {
    stderr.write(`[prepare-husky] Husky terminated by signal ${result.signal}.\n`);
    return 1;
  }

  if (typeof result.status === 'number') {
    return result.status;
  }

  return 1;
}

if (require.main === module) {
  process.exitCode = runPrepareHusky();
}

module.exports = {
  SKIP_ENV_VAR,
  resolveHuskyExecutable,
  quoteForWindowsCmd,
  buildSpawnSpec,
  runPrepareHusky,
};
