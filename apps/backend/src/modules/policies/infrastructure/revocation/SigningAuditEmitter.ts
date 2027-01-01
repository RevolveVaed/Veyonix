/**
 * Signing lifecycle audit emitter (VEYONIX-T0M.32).
 *
 * `audit_logs.action` is a PostgreSQL enum without signing-lifecycle values, so
 * lifecycle events are emitted as fixed-schema, redacted structured records
 * through the existing Pino pipeline. Persisting them requires the additive enum
 * migration proposed in the T0M.32 design note (§8). This emitter is the single
 * seam where a DB-backed writer can be plugged in later.
 *
 * Records NEVER contain key material, signatures, credentials, policy payloads or
 * raw vendor errors: only closed-enum event codes, role/provider, organization id,
 * keyId, correlation id and a whitelisted error code.
 */
export type SigningAuditEventCode =
  | 'SIGNING_PROVIDER_INITIALIZED'
  | 'SIGNING_PROVIDER_INIT_FAILED'
  | 'SIGNING_PROVIDER_DEGRADED'
  | 'SIGNING_PROVIDER_RECOVERED'
  | 'SIGNING_OPERATION_FAILED'
  | 'SIGNING_REVOCATION_APPLIED'
  | 'SIGNING_REVOCATION_PUBLISHED'
  | 'SIGNING_REVOCATION_PUBLISH_FAILED'
  | 'SIGNING_REVOCATION_EVENT_REJECTED'
  | 'SIGNING_REVOCATION_RECONCILED'
  | 'SIGNING_REVOCATION_RECONCILE_FAILED'
  | 'SIGNING_REVOCATION_SYNC_DEGRADED'
  | 'SIGNING_REVOCATION_SYNC_RECOVERED';

export interface SigningAuditRecord {
  event: SigningAuditEventCode;
  severity: 'INFO' | 'WARNING' | 'CRITICAL';
  role?: string;
  provider?: string;
  organizationId?: string;
  keyId?: string;
  outcome?: string;
  errorCode?: string;
  correlationId?: string;
}

export interface SigningAuditEmitter {
  emit(record: SigningAuditRecord): void;
}

export interface AuditLogSink {
  info(obj: Record<string, unknown>, msg?: string): void;
  warn(obj: Record<string, unknown>, msg?: string): void;
  error(obj: Record<string, unknown>, msg?: string): void;
}

const SAFE_TEXT = /^[A-Za-z0-9._:-]{1,128}$/;

function safe(value: string | undefined): string | undefined {
  return value !== undefined && SAFE_TEXT.test(value) ? value : undefined;
}

export class LogSigningAuditEmitter implements SigningAuditEmitter {
  constructor(private readonly sink: AuditLogSink) {}

  emit(record: SigningAuditRecord): void {
    const safeRecord: Record<string, unknown> = {
      audit: 'signing',
      event: record.event,
      severity: record.severity,
      role: safe(record.role),
      provider: safe(record.provider),
      organizationId: safe(record.organizationId),
      keyId: safe(record.keyId),
      outcome: safe(record.outcome),
      errorCode: safe(record.errorCode),
      correlationId: safe(record.correlationId),
    };
    const msg = `[signing-audit] ${record.event}`;
    try {
      if (record.severity === 'CRITICAL') this.sink.error(safeRecord, msg);
      else if (record.severity === 'WARNING') this.sink.warn(safeRecord, msg);
      else this.sink.info(safeRecord, msg);
    } catch {
      // Audit emission must never break signing or revocation handling.
    }
  }
}

export const NOOP_SIGNING_AUDIT: SigningAuditEmitter = { emit: () => undefined };
