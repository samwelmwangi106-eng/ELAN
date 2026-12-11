import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';

const VERSION = 1;

/**
 * Application-level encryption for secrets that must be recoverable (TOTP seeds), plus keyed hashing for
 * secrets that need not be (recovery codes). The key lives in configuration, never in the database, so a
 * database leak alone yields neither seeds nor usable recovery-code hashes.
 *
 * Format: version(1) | iv(12) | tag(16) | ciphertext. The associated data binds a ciphertext to its owner
 * so it cannot be copied onto another account's row.
 */
export class SecretBox {
  constructor(private readonly key: Buffer) {
    if (key.length !== 32) throw new Error('SecretBox key must be exactly 32 bytes');
  }

  static fromBase64(b64: string): SecretBox {
    return new SecretBox(Buffer.from(b64, 'base64'));
  }

  seal(plaintext: string, aad: string): Buffer {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    cipher.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return Buffer.concat([Buffer.from([VERSION]), iv, cipher.getAuthTag(), ct]);
  }

  open(sealed: Buffer, aad: string): string {
    if (sealed.length < 30 || sealed[0] !== VERSION) throw new Error('unrecognised secret format');
    const decipher = createDecipheriv('aes-256-gcm', this.key, sealed.subarray(1, 13));
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(sealed.subarray(13, 29));
    return Buffer.concat([decipher.update(sealed.subarray(29)), decipher.final()]).toString('utf8');
  }

  /** Keyed, domain-separated hash (HMAC-SHA256). Deterministic, so it can be looked up. */
  keyedHash(domain: string, value: string): Buffer {
    return createHmac('sha256', this.key).update(`${domain}\0${value}`).digest();
  }
}
