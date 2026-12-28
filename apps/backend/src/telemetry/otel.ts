/**
 * Veyonix Backend — OpenTelemetry SDK & Trace Correlation
 *
 * Opt-in via `OTEL_ENABLED=true`. When disabled, `getActiveTraceContext()` is
 * a zero-overhead check against the global OTel API and returns `{}`.
 */
import { context, trace } from '@opentelemetry/api';
import { NodeSDK } from '@opentelemetry/sdk-node';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';
import { resourceFromAttributes } from '@opentelemetry/resources';
import { ATTR_SERVICE_NAME, ATTR_SERVICE_VERSION } from '@opentelemetry/semantic-conventions';
import { env } from '@config/index';

let sdk: NodeSDK | null = null;

export function startTelemetry(serviceName: string = env.OTEL_SERVICE_NAME): boolean {
  if (!env.OTEL_ENABLED || sdk) {
    return false;
  }

  const traceExporter = env.OTEL_EXPORTER_OTLP_ENDPOINT
    ? new OTLPTraceExporter({ url: env.OTEL_EXPORTER_OTLP_ENDPOINT })
    : undefined;

  sdk = new NodeSDK({
    resource: resourceFromAttributes({
      [ATTR_SERVICE_NAME]: serviceName,
      [ATTR_SERVICE_VERSION]: env.APP_VERSION,
      'deployment.environment': env.NODE_ENV,
    }),
    ...(traceExporter ? { traceExporter } : {}),
  });

  sdk.start();
  return true;
}

export async function shutdownTelemetry(): Promise<void> {
  if (!sdk) return;
  const activeSdk = sdk;
  sdk = null;
  await activeSdk.shutdown();
}

/**
 * Returns the active OpenTelemetry `trace_id` and `span_id` for Pino log correlation.
 */
export function getActiveTraceContext(ctx: ReturnType<typeof context.active> = context.active()): {
  trace_id?: string;
  span_id?: string;
} {
  const span = trace.getSpan(ctx);
  if (!span) return {};
  const spanContext = span.spanContext();
  if (!spanContext.traceId || spanContext.traceId === '00000000000000000000000000000000') {
    return {};
  }
  return {
    trace_id: spanContext.traceId,
    span_id: spanContext.spanId,
  };
}
