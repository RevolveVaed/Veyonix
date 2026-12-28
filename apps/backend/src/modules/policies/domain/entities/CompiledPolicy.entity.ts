export interface CompiledPolicy {
  deviceId: string;
  payload: Record<string, unknown>;
  hash: string;
  compiledAt: Date;
}
