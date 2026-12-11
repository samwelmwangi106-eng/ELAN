export interface MailMessage {
  to: string;
  subject: string;
  text: string;
}

/** Outbound email port. Real providers implement this; the domain never imports a provider. */
export interface Mailer {
  send(message: MailMessage): Promise<void>;
}

/** Test adapter: records messages in memory. NOT a delivery mechanism. */
export class MemoryMailer implements Mailer {
  readonly sent: MailMessage[] = [];
  async send(message: MailMessage): Promise<void> {
    this.sent.push(message);
  }
}

/** Development adapter: prints the message. NOT a delivery mechanism. */
export class ConsoleMailer implements Mailer {
  async send(message: MailMessage): Promise<void> {
    // eslint-disable-next-line no-console
    console.log(`[dev mail] to=${message.to} subject=${message.subject}\n${message.text}`);
  }
}

/**
 * Sends a message without ever failing the request that triggered it: the account change has already been
 * committed, and the person can ask for the email again. Failures are logged, never swallowed silently.
 * (A transactional outbox with retries is planned; see docs/phase-1-report.md.)
 */
export async function sendSafely(
  mailer: Mailer,
  message: MailMessage,
  log: { error: (obj: unknown, msg?: string) => void },
): Promise<void> {
  try {
    await mailer.send(message);
  } catch (err) {
    log.error({ err, to: 'redacted' }, 'failed to send email');
  }
}
