/**
 * Veyonix C2 Command Capability Registry (Tier 0F — Workstream C)
 *
 * Single authoritative source of truth for all 14 endpoint commands, synchronized
 * with the Rust Windows Agent (`apps/agent/crates/commands/src/dispatcher.rs`).
 *
 * Security invariant: No unsupported or unsafe command may ever be queued as if
 * supported or return a fake-success outcome.
 */

export type CommandClassification =
  'SUPPORTED' | 'PARTIALLY_SUPPORTED' | 'UNSUPPORTED' | 'UNSAFE_TO_ENABLE' | 'BLOCKED_BY_PLATFORM';

export interface CommandCapabilitySpec {
  command: string;
  backendEnumSupported: boolean;
  classification: CommandClassification;
  intendedBehavior: string;
  platformSupport: string;
  requiredPermission: 'commands.execute' | 'devices.manage';
  requiredPrivilegeLevel: 'USER' | 'LOCAL_SYSTEM';
  defaultTimeoutSecs: number;
  retryable: boolean;
  auditSeverity: 'INFO' | 'WARNING' | 'CRITICAL';
  verificationLevel: string;
  limitationNote: string;
}

export const C2_COMMAND_CAPABILITIES: readonly CommandCapabilitySpec[] = [
  {
    command: 'PING',
    backendEnumSupported: false,
    classification: 'SUPPORTED',
    intendedBehavior: 'Health-check liveness round-trip over WebSocket/agent dispatcher.',
    platformSupport: 'Windows, Linux',
    requiredPermission: 'commands.execute',
    requiredPrivilegeLevel: 'USER',
    defaultTimeoutSecs: 15,
    retryable: true,
    auditSeverity: 'INFO',
    verificationLevel: 'Unit + E2E verified',
    limitationNote: 'Transport-level ping over /ws/v1/agent; not queued in CommandType DB enum.',
  },
  {
    command: 'GET_AGENT_STATUS',
    backendEnumSupported: true,
    classification: 'SUPPORTED',
    intendedBehavior:
      'Returns live agent version, uptime, active policy hash, and runtime posture.',
    platformSupport: 'Windows, Linux',
    requiredPermission: 'commands.execute',
    requiredPrivilegeLevel: 'USER',
    defaultTimeoutSecs: 30,
    retryable: true,
    auditSeverity: 'INFO',
    verificationLevel: 'Rust unit + Backend E2E verified',
    limitationNote:
      'Fully implemented across backend queue, WS dispatch, REST poll, and Rust agent.',
  },
  {
    command: 'REFRESH_POLICY',
    backendEnumSupported: true,
    classification: 'SUPPORTED',
    intendedBehavior:
      'Triggers immediate ETag-aware policy sync and enforcement engine application.',
    platformSupport: 'Windows, Linux',
    requiredPermission: 'commands.execute',
    requiredPrivilegeLevel: 'LOCAL_SYSTEM',
    defaultTimeoutSecs: 60,
    retryable: true,
    auditSeverity: 'INFO',
    verificationLevel: 'Rust orchestrator + Backend E2E verified',
    limitationNote: 'Windows hosts/registry enforcement requires native Windows VM verification.',
  },
  {
    command: 'SYNC_TELEMETRY',
    backendEnumSupported: true,
    classification: 'SUPPORTED',
    intendedBehavior:
      'Flushes buffered encrypted sled telemetry queue immediately with ACK verification.',
    platformSupport: 'Windows, Linux',
    requiredPermission: 'commands.execute',
    requiredPrivilegeLevel: 'USER',
    defaultTimeoutSecs: 60,
    retryable: true,
    auditSeverity: 'INFO',
    verificationLevel: 'Rust orchestrator + Backend E2E verified',
    limitationNote: 'Fully implemented; bounded batch flush with cross-partition idempotency.',
  },
  {
    command: 'COLLECT_DIAGNOSTICS',
    backendEnumSupported: true,
    classification: 'SUPPORTED',
    intendedBehavior:
      'Collects redacted runtime diagnostics (agent version, OS, uptime, policy hash, queue depth, CPU/RAM) with zero secrets.',
    platformSupport: 'Windows, Linux',
    requiredPermission: 'commands.execute',
    requiredPrivilegeLevel: 'USER',
    defaultTimeoutSecs: 45,
    retryable: true,
    auditSeverity: 'INFO',
    verificationLevel: 'Rust unit + Backend E2E verified (Tier 0F)',
    limitationNote:
      'Returns structured redacted diagnostics summary; full file bundle upload deferred.',
  },
  {
    command: 'ENABLE_FOCUS_MODE',
    backendEnumSupported: true,
    classification: 'SUPPORTED',
    intendedBehavior:
      'Activates bounded focus mode rules via FocusModeEnforcer (optional durationSecs 60..28800).',
    platformSupport: 'Windows, Linux',
    requiredPermission: 'commands.execute',
    requiredPrivilegeLevel: 'LOCAL_SYSTEM',
    defaultTimeoutSecs: 30,
    retryable: true,
    auditSeverity: 'INFO',
    verificationLevel: 'Rust unit + orchestrator verified (Tier 0F)',
    limitationNote: 'Bounded duration validated; Windows user-session toast notification deferred.',
  },
  {
    command: 'DISABLE_FOCUS_MODE',
    backendEnumSupported: true,
    classification: 'SUPPORTED',
    intendedBehavior: 'Rolls back active focus mode rules via FocusModeEnforcer immediately.',
    platformSupport: 'Windows, Linux',
    requiredPermission: 'commands.execute',
    requiredPrivilegeLevel: 'LOCAL_SYSTEM',
    defaultTimeoutSecs: 30,
    retryable: true,
    auditSeverity: 'INFO',
    verificationLevel: 'Rust unit + orchestrator verified (Tier 0F)',
    limitationNote: 'Idempotent rollback when focus mode is inactive.',
  },
  {
    command: 'RESTART_AGENT',
    backendEnumSupported: true,
    classification: 'SUPPORTED',
    intendedBehavior:
      'Acknowledges command, completes clean orchestrator shutdown drain, and triggers SCM/supervisor restart.',
    platformSupport: 'Windows (SCM recovery), Linux (systemd/supervisor)',
    requiredPermission: 'devices.manage',
    requiredPrivilegeLevel: 'LOCAL_SYSTEM',
    defaultTimeoutSecs: 45,
    retryable: false,
    auditSeverity: 'WARNING',
    verificationLevel:
      'Rust orchestrator graceful-restart verified (Tier 0F); Windows SCM live test BLOCKED',
    limitationNote:
      'Requires Windows SCM recovery or external process supervisor to relaunch process.',
  },
  {
    command: 'LOCK_DEVICE',
    backendEnumSupported: true,
    classification: 'BLOCKED_BY_PLATFORM',
    intendedBehavior:
      'Locks active interactive desktop via LockWorkStation (session > 0) or WTSDisconnectSession (Session 0 LocalSystem).',
    platformSupport: 'Windows only (returns UNSUPPORTED_PLATFORM on Linux)',
    requiredPermission: 'devices.manage',
    requiredPrivilegeLevel: 'LOCAL_SYSTEM',
    defaultTimeoutSecs: 30,
    retryable: false,
    auditSeverity: 'WARNING',
    verificationLevel: 'Windows GNU cross-compiled + unit tested; native Windows 10/11 VM BLOCKED',
    limitationNote: 'Allowed to dispatch to Windows endpoints; fails cleanly on non-Windows.',
  },
  {
    command: 'UPDATE_AGENT',
    backendEnumSupported: true,
    classification: 'PARTIALLY_SUPPORTED',
    intendedBehavior:
      'Verifies Ed25519 signed release manifest, anti-downgrade SemVer floor, and artifact SHA-256; stages update with rollback state.',
    platformSupport: 'Windows (MSI execution BLOCKED on Linux / Authenticode cert pending)',
    requiredPermission: 'devices.manage',
    requiredPrivilegeLevel: 'LOCAL_SYSTEM',
    defaultTimeoutSecs: 300,
    retryable: true,
    auditSeverity: 'WARNING',
    verificationLevel:
      'Rust cryptographic verification & rollback unit-tested (Tier 0F); Windows VM MSI execution BLOCKED',
    limitationNote:
      'Cryptographic manifest/SHA-256/rollback engine verified; production Authenticode signing BLOCKED.',
  },
  {
    command: 'QUARANTINE_DEVICE',
    backendEnumSupported: true,
    classification: 'UNSAFE_TO_ENABLE',
    intendedBehavior:
      'Isolates compromised endpoint network stack while keeping control-plane tunnel alive.',
    platformSupport: 'Not yet implemented (requires WFP kernel/firewall driver qualification)',
    requiredPermission: 'devices.manage',
    requiredPrivilegeLevel: 'LOCAL_SYSTEM',
    defaultTimeoutSecs: 60,
    retryable: false,
    auditSeverity: 'CRITICAL',
    verificationLevel: 'Explicitly rejected with UNSUPPORTED_CAPABILITY',
    limitationNote:
      'Disabled fail-closed until WFP fail-safe control-plane allowlist is VM-qualified.',
  },
  {
    command: 'SHUTDOWN_AGENT',
    backendEnumSupported: false,
    classification: 'UNSAFE_TO_ENABLE',
    intendedBehavior: 'Permanently stops the endpoint security agent without automatic restart.',
    platformSupport: 'Disabled by safety policy',
    requiredPermission: 'devices.manage',
    requiredPrivilegeLevel: 'LOCAL_SYSTEM',
    defaultTimeoutSecs: 30,
    retryable: false,
    auditSeverity: 'CRITICAL',
    verificationLevel: 'Explicitly rejected with UNSUPPORTED_CAPABILITY',
    limitationNote:
      'Remote permanent agent shutdown without physical recovery is unsafe in managed fleets.',
  },
  {
    command: 'REFRESH_CERTIFICATE',
    backendEnumSupported: false,
    classification: 'UNSUPPORTED',
    intendedBehavior: 'Rotates mutual-TLS X.509 client certificate.',
    platformSupport: 'Not implemented (Ed25519 challenge-response JWT active)',
    requiredPermission: 'devices.manage',
    requiredPrivilegeLevel: 'LOCAL_SYSTEM',
    defaultTimeoutSecs: 60,
    retryable: false,
    auditSeverity: 'WARNING',
    verificationLevel: 'Explicitly rejected with UNSUPPORTED_CAPABILITY',
    limitationNote:
      'Device authentication uses Ed25519 keys + short-lived JWTs; mTLS rotation not enabled.',
  },
  {
    command: 'UPDATE_CONFIGURATION',
    backendEnumSupported: false,
    classification: 'UNSUPPORTED',
    intendedBehavior: 'Replaces agent TOML configuration remotely.',
    platformSupport: 'Not implemented',
    requiredPermission: 'devices.manage',
    requiredPrivilegeLevel: 'LOCAL_SYSTEM',
    defaultTimeoutSecs: 30,
    retryable: false,
    auditSeverity: 'WARNING',
    verificationLevel: 'Explicitly rejected with UNSUPPORTED_CAPABILITY',
    limitationNote: 'Requires signed configuration schema validation before enabling.',
  },
] as const;

const CAPABILITY_BY_NAME = new Map<string, CommandCapabilitySpec>(
  C2_COMMAND_CAPABILITIES.map((spec) => [spec.command, spec]),
);

export function getCommandCapability(commandType: string): CommandCapabilitySpec | undefined {
  return CAPABILITY_BY_NAME.get(commandType.trim().toUpperCase());
}

/**
 * Returns whether the backend control plane is permitted to enqueue and dispatch
 * a command of `commandType`. `UNSUPPORTED` and `UNSAFE_TO_ENABLE` commands MUST
 * be rejected immediately with `UNSUPPORTED_CAPABILITY`.
 */
export function isCommandDispatchable(commandType: string): {
  dispatchable: boolean;
  spec: CommandCapabilitySpec | null;
} {
  const spec = getCommandCapability(commandType);
  if (!spec || !spec.backendEnumSupported) {
    return { dispatchable: false, spec: spec ?? null };
  }
  const dispatchable =
    spec.classification === 'SUPPORTED' ||
    spec.classification === 'BLOCKED_BY_PLATFORM' ||
    spec.classification === 'PARTIALLY_SUPPORTED';
  return { dispatchable, spec };
}
