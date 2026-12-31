/**
 * Fastify Request AbortSignal Binding Helper (VEYONIX-T0M.31)
 *
 * Propagates client disconnect / request abort events into `SigningRequestOptions.signal`
 * so slow external KMS/HSM signing calls cancel deterministically instead of leaking
 * promises or holding server resources after client disconnect.
 */
import type { FastifyReply, FastifyRequest } from 'fastify';

export interface BoundRequestSigningSignal {
  signal: AbortSignal;
  correlationId?: string;
  cleanup(): void;
}

type RequestWithOptionalSignal = FastifyRequest & {
  signal?: AbortSignal;
};

export function createRequestSigningSignal(
  request: FastifyRequest,
  reply?: FastifyReply,
): BoundRequestSigningSignal {
  const controller = new AbortController();
  const reqWithSignal = request as RequestWithOptionalSignal;
  const externalSignal = reqWithSignal.signal;

  const rawReq = request.raw as
    | (NodeJS.EventEmitter & { aborted?: boolean; destroyed?: boolean; complete?: boolean })
    | undefined;
  const rawRes = reply?.raw as
    (NodeJS.EventEmitter & { writableEnded?: boolean; destroyed?: boolean }) | undefined;

  const abortNow = (reason?: unknown): void => {
    if (!controller.signal.aborted) {
      controller.abort(reason ?? new Error('Client aborted signing request'));
    }
  };

  const onExternalAbort = (): void => {
    abortNow(externalSignal?.reason);
  };
  const onReqAborted = (): void => {
    abortNow(new Error('HTTP request aborted before signing completed'));
  };
  const onResClose = (): void => {
    if (rawRes && !rawRes.writableEnded) {
      abortNow(new Error('HTTP response socket closed before signing completed'));
    }
  };

  if (externalSignal?.aborted) {
    abortNow(externalSignal.reason);
  } else if (externalSignal) {
    externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }

  if (rawReq?.aborted) {
    onReqAborted();
  } else if (rawReq && typeof rawReq.on === 'function') {
    rawReq.on('aborted', onReqAborted);
  }

  if (rawRes && typeof rawRes.on === 'function') {
    rawRes.on('close', onResClose);
  }

  const headerCorr = request.headers?.['x-correlation-id'];
  const correlationId =
    typeof headerCorr === 'string' && headerCorr.trim().length > 0
      ? headerCorr.trim()
      : typeof request.id === 'string'
        ? request.id
        : undefined;

  return {
    signal: controller.signal,
    correlationId,
    cleanup: () => {
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
      if (rawReq) {
        if (typeof rawReq.off === 'function') {
          rawReq.off('aborted', onReqAborted);
        } else if (typeof rawReq.removeListener === 'function') {
          rawReq.removeListener('aborted', onReqAborted);
        }
      }
      if (rawRes) {
        if (typeof rawRes.off === 'function') {
          rawRes.off('close', onResClose);
        } else if (typeof rawRes.removeListener === 'function') {
          rawRes.removeListener('close', onResClose);
        }
      }
    },
  };
}
