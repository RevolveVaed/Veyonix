import * as net from 'node:net';
import * as tls from 'node:tls';
import { mailConfig } from '@config/mail';

export interface OutgoingEmail {
  to: string;
  subject: string;
  text: string;
  html?: string;
  fromName?: string;
  fromAddress?: string;
}

export interface MailSendResult {
  provider: string;
  messageId: string;
}

export interface IMailTransport {
  readonly providerName: string;
  send(message: OutgoingEmail): Promise<MailSendResult>;
}

export class MailDeliveryError extends Error {
  public readonly code: string;
  public readonly retryable: boolean;

  constructor(code: string, message: string, retryable = true) {
    super(sanitizeMailError(message));
    this.name = 'MailDeliveryError';
    this.code = code;
    this.retryable = retryable;
  }
}

/**
 * Strips query tokens, bearer secrets, and long hex strings from mail errors
 * before persisting `lastError` in PostgreSQL or emitting structured logs.
 */
export function sanitizeMailError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return raw
    .replace(/(token|secret|password|authorization|api[_-]?key)=([^\s&;]+)/gi, '$1=[REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
    .replace(/AUTH\s+PLAIN\s+[A-Za-z0-9+/=]+/gi, 'AUTH PLAIN [REDACTED]')
    .replace(/\b[a-f0-9]{32,}\b/gi, '[REDACTED_HEX]')
    .replace(/[\r\n]+/g, ' ')
    .slice(0, 500);
}

function assertNoHeaderInjection(value: string, fieldName: string): void {
  if (/[\r\n\0]/.test(value)) {
    throw new MailDeliveryError(
      'INVALID_EMAIL_HEADER',
      `Invalid control characters detected in email ${fieldName}.`,
      false,
    );
  }
}

function dotStuff(body: string): string {
  return body
    .replace(/\r?\n/g, '\r\n')
    .split('\r\n')
    .map((line) => (line.startsWith('.') ? `.${line}` : line))
    .join('\r\n');
}

function encodeMimeHeader(value: string): string {
  return /[^\x20-\x7E]/.test(value)
    ? `=?UTF-8?B?${Buffer.from(value, 'utf8').toString('base64')}?=`
    : value;
}

export interface SmtpTransportOptions {
  host: string;
  port: number;
  secure: boolean;
  auth?: { user: string; pass: string };
  timeoutMs?: number;
  fromName: string;
  fromAddress: string;
  /** Optional TLS overrides (e.g., private/enterprise CA bundle). `rejectUnauthorized` defaults to `true`. */
  tlsOptions?: Pick<
    tls.ConnectionOptions,
    'ca' | 'servername' | 'rejectUnauthorized' | 'minVersion'
  >;
}

/**
 * Zero-dependency RFC 5321 SMTP transport using Node built-in `net`/`tls`.
 * Supports Mailpit (local dev), internal SMTP relays, and AUTH PLAIN over TLS.
 */
export class SmtpMailTransport implements IMailTransport {
  public readonly providerName = 'SMTP';
  private readonly timeoutMs: number;

  constructor(private readonly options: SmtpTransportOptions) {
    this.timeoutMs = options.timeoutMs ?? 10_000;
  }

  async send(message: OutgoingEmail): Promise<MailSendResult> {
    const fromName = message.fromName ?? this.options.fromName;
    const fromAddress = message.fromAddress ?? this.options.fromAddress;

    assertNoHeaderInjection(message.to, 'recipient');
    assertNoHeaderInjection(message.subject, 'subject');
    assertNoHeaderInjection(fromName, 'fromName');
    assertNoHeaderInjection(fromAddress, 'fromAddress');

    const socket = await this.connect();
    try {
      const greeting = await this.readResponse(socket);
      if (!greeting.startsWith('220')) {
        throw new MailDeliveryError('SMTP_GREETING_ERROR', `SMTP rejected greeting: ${greeting}`);
      }

      const ehlo = await this.sendCommand(socket, 'EHLO veyonix.local');
      if (!ehlo.startsWith('250')) {
        throw new MailDeliveryError('SMTP_EHLO_ERROR', `SMTP EHLO failed: ${ehlo}`);
      }

      if (this.options.auth) {
        const creds = Buffer.from(
          `\0${this.options.auth.user}\0${this.options.auth.pass}`,
          'utf8',
        ).toString('base64');
        const authRes = await this.sendCommand(socket, `AUTH PLAIN ${creds}`);
        if (!authRes.startsWith('235')) {
          throw new MailDeliveryError('SMTP_AUTH_ERROR', `SMTP AUTH failed: ${authRes}`, false);
        }
      }

      const mailFrom = await this.sendCommand(socket, `MAIL FROM:<${fromAddress}>`);
      if (!mailFrom.startsWith('250')) {
        throw new MailDeliveryError(
          'SMTP_MAIL_FROM_ERROR',
          `SMTP MAIL FROM failed: ${mailFrom}`,
          !mailFrom.startsWith('5'),
        );
      }

      const rcptTo = await this.sendCommand(socket, `RCPT TO:<${message.to}>`);
      if (!rcptTo.startsWith('250') && !rcptTo.startsWith('251')) {
        throw new MailDeliveryError(
          'SMTP_RCPT_TO_ERROR',
          `SMTP RCPT TO failed: ${rcptTo}`,
          !rcptTo.startsWith('5'),
        );
      }

      const dataReady = await this.sendCommand(socket, 'DATA');
      if (!dataReady.startsWith('354')) {
        throw new MailDeliveryError(
          'SMTP_DATA_ERROR',
          `SMTP DATA rejected: ${dataReady}`,
          !dataReady.startsWith('5'),
        );
      }

      const messageId = `<${Date.now()}.${Math.random().toString(36).slice(2)}@veyonix.local>`;
      const headers = [
        `From: "${fromName.replace(/"/g, '')}" <${fromAddress}>`,
        `To: <${message.to}>`,
        `Subject: ${encodeMimeHeader(message.subject)}`,
        `Date: ${new Date().toUTCString()}`,
        `Message-ID: ${messageId}`,
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=UTF-8',
        'Content-Transfer-Encoding: 8bit',
      ];
      const payload = `${headers.join('\r\n')}\r\n\r\n${dotStuff(message.text)}\r\n.`;
      const dataRes = await this.sendCommand(socket, payload);
      if (!dataRes.startsWith('250')) {
        throw new MailDeliveryError(
          'SMTP_SEND_ERROR',
          `SMTP delivery failed: ${dataRes}`,
          !dataRes.startsWith('5'),
        );
      }

      await this.sendCommand(socket, 'QUIT').catch(() => undefined);
      return { provider: this.providerName, messageId };
    } finally {
      socket.destroy();
    }
  }

  private connect(): Promise<net.Socket | tls.TLSSocket> {
    return new Promise((resolve, reject) => {
      const onError = (err: Error) => {
        reject(
          new MailDeliveryError('SMTP_CONNECT_ERROR', `SMTP connection failed: ${err.message}`),
        );
      };
      const effectiveServername = this.options.tlsOptions?.servername ?? this.options.host;
      const socket = this.options.secure
        ? tls.connect({
            host: this.options.host,
            port: this.options.port,
            ...(net.isIP(effectiveServername) === 0 ? { servername: effectiveServername } : {}),
            rejectUnauthorized: this.options.tlsOptions?.rejectUnauthorized ?? true,
            minVersion: this.options.tlsOptions?.minVersion ?? 'TLSv1.2',
            ...(this.options.tlsOptions?.ca ? { ca: this.options.tlsOptions.ca } : {}),
          })
        : net.createConnection({ host: this.options.host, port: this.options.port });

      const onTimeout = () => {
        socket.destroy();
        reject(new MailDeliveryError('SMTP_TIMEOUT', 'SMTP connection timed out.'));
      };
      socket.setTimeout(this.timeoutMs);
      socket.once('timeout', onTimeout);
      socket.once('error', onError);
      socket.once(this.options.secure ? 'secureConnect' : 'connect', () => {
        socket.off('error', onError);
        socket.off('timeout', onTimeout);
        resolve(socket);
      });
    });
  }

  private sendCommand(socket: net.Socket | tls.TLSSocket, command: string): Promise<string> {
    return new Promise((resolve, reject) => {
      socket.write(`${command}\r\n`, 'utf8', (err) => {
        if (err) {
          reject(new MailDeliveryError('SMTP_WRITE_ERROR', `SMTP write failed: ${err.message}`));
          return;
        }
        this.readResponse(socket).then(resolve, reject);
      });
    });
  }

  private readResponse(socket: net.Socket | tls.TLSSocket): Promise<string> {
    return new Promise((resolve, reject) => {
      let buffer = '';
      const cleanup = () => {
        socket.off('data', onData);
        socket.off('error', onError);
        socket.off('end', onEnd);
        socket.off('close', onClose);
        socket.off('timeout', onTimeout);
      };
      const onError = (err: Error) => {
        cleanup();
        reject(new MailDeliveryError('SMTP_READ_ERROR', `SMTP read failed: ${err.message}`));
      };
      const onEnd = () => {
        cleanup();
        reject(new MailDeliveryError('SMTP_CLOSED', 'SMTP connection closed unexpectedly.'));
      };
      const onClose = () => {
        cleanup();
        reject(
          new MailDeliveryError('SMTP_CLOSED', 'SMTP socket closed before response completed.'),
        );
      };
      const onTimeout = () => {
        cleanup();
        socket.destroy();
        reject(new MailDeliveryError('SMTP_TIMEOUT', 'SMTP read timed out.'));
      };
      const onData = (chunk: Buffer) => {
        buffer += chunk.toString('utf8');
        const lines = buffer.split(/\r?\n/).filter((l) => l.length > 0);
        const last = lines[lines.length - 1];
        // Final SMTP response line has a space (not hyphen) at index 3: e.g. "250 OK"
        if (last && /^\d{3} /.test(last)) {
          cleanup();
          resolve(last);
        }
      };
      socket.on('data', onData);
      socket.once('error', onError);
      socket.once('end', onEnd);
      socket.once('close', onClose);
      socket.once('timeout', onTimeout);
    });
  }
}

export class ResendMailTransport implements IMailTransport {
  public readonly providerName = 'RESEND';

  constructor(
    private readonly options: {
      apiKey: string;
      fromName: string;
      fromAddress: string;
      timeoutMs?: number;
      endpointUrl?: string;
    },
  ) {}

  async send(message: OutgoingEmail): Promise<MailSendResult> {
    const fromName = message.fromName ?? this.options.fromName;
    const fromAddress = message.fromAddress ?? this.options.fromAddress;
    assertNoHeaderInjection(message.to, 'recipient');
    assertNoHeaderInjection(message.subject, 'subject');
    assertNoHeaderInjection(fromName, 'fromName');
    assertNoHeaderInjection(fromAddress, 'fromAddress');

    const endpoint = this.options.endpointUrl ?? 'https://api.resend.com/emails';
    const parsedEndpoint = new URL(endpoint);
    const isLocalLoopback =
      parsedEndpoint.hostname === '127.0.0.1' || parsedEndpoint.hostname === 'localhost';
    if (parsedEndpoint.protocol !== 'https:' && !isLocalLoopback) {
      throw new MailDeliveryError(
        'RESEND_INSECURE_ENDPOINT',
        'Resend transport requires HTTPS for non-loopback endpoints.',
        false,
      );
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.options.timeoutMs ?? 10_000);
    timer.unref();
    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.options.apiKey}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          from: `${fromName} <${fromAddress}>`,
          to: [message.to],
          subject: message.subject,
          text: message.text,
          ...(message.html ? { html: message.html } : {}),
        }),
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new MailDeliveryError(
          'RESEND_HTTP_ERROR',
          `Resend API returned HTTP ${response.status}`,
          response.status >= 500 || response.status === 429,
        );
      }

      const data = (await response.json()) as { id?: string };
      return {
        provider: this.providerName,
        messageId: data.id ?? 'resend-accepted',
      };
    } catch (err) {
      if (err instanceof MailDeliveryError) throw err;
      throw new MailDeliveryError(
        'RESEND_REQUEST_ERROR',
        `Resend delivery failed: ${sanitizeMailError(err)}`,
      );
    } finally {
      clearTimeout(timer);
    }
  }
}

/**
 * Fail-closed transport used when a mail provider is missing credentials or unimplemented.
 * NEVER falsely reports delivery success.
 */
export class UnconfiguredMailTransport implements IMailTransport {
  public readonly providerName: string;

  constructor(
    private readonly reason: string,
    providerName = 'UNCONFIGURED',
  ) {
    this.providerName = providerName;
  }

  async send(): Promise<MailSendResult> {
    throw new MailDeliveryError('MAIL_PROVIDER_NOT_CONFIGURED', this.reason, false);
  }
}

export function createMailTransportFromConfig(cfg = mailConfig): IMailTransport {
  if (cfg.provider === 'RESEND') {
    if (!cfg.resend.apiKey) {
      return new UnconfiguredMailTransport(
        'MAIL_PROVIDER=RESEND requires RESEND_API_KEY to be configured.',
        'RESEND',
      );
    }
    return new ResendMailTransport({
      apiKey: cfg.resend.apiKey,
      fromName: cfg.from.name,
      fromAddress: cfg.from.address,
    });
  }

  if (cfg.provider === 'SMTP') {
    if (!cfg.smtp.host) {
      return new UnconfiguredMailTransport(
        'MAIL_PROVIDER=SMTP requires SMTP_HOST to be configured.',
        'SMTP',
      );
    }
    return new SmtpMailTransport({
      host: cfg.smtp.host,
      port: cfg.smtp.port,
      secure: cfg.smtp.secure,
      auth: cfg.smtp.auth,
      fromName: cfg.from.name,
      fromAddress: cfg.from.address,
    });
  }

  return new UnconfiguredMailTransport(
    `MAIL_PROVIDER=${cfg.provider} transport adapter is not implemented in this runtime.`,
    cfg.provider,
  );
}
