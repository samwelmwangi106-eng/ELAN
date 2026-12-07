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
