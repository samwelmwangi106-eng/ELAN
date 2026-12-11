import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { SecretBox } from '../src/platform/secretbox.js';
import { base32Decode, base32Encode, generateTotpSecret, matchTotp, otpauthUri, timeStep, totpCode } from '../src/platform/totp.js';

// RFC 6238 Appendix B: shared secret "12345678901234567890", HMAC-SHA1. The RFC lists 8-digit codes;
// the 6-digit code is the same value truncated to its last six digits.
const RFC_SECRET = base32Encode(Buffer.from('12345678901234567890'));
const RFC_VECTORS: Array<[number, string]> = [
  [59, '287082'],
  [1111111109, '081804'],
  [1111111111, '050471'],
  [1234567890, '005924'],
  [2000000000, '279037'],
  [20000000000, '353130'],
];

describe('TOTP (RFC 6238)', () => {
  it.each(RFC_VECTORS)('matches the published vector at t=%i', (t, expected) => {
    expect(totpCode(RFC_SECRET, timeStep(t * 1000))).toBe(expected);
  });

  it('round-trips base32 and rejects invalid characters', () => {
    const raw = randomBytes(20);
    expect(base32Decode(base32Encode(raw)).equals(raw)).toBe(true);
    expect(() => base32Decode('not*base32')).toThrow();
  });

  it('accepts +-1 step of drift but not more, and returns the matched step', () => {
    const now = 1_700_000_000_000;
    const step = timeStep(now);
    expect(matchTotp(RFC_SECRET, totpCode(RFC_SECRET, step), now)).toBe(step);
    expect(matchTotp(RFC_SECRET, totpCode(RFC_SECRET, step - 1), now)).toBe(step - 1);
    expect(matchTotp(RFC_SECRET, totpCode(RFC_SECRET, step + 1), now)).toBe(step + 1);
    expect(matchTotp(RFC_SECRET, totpCode(RFC_SECRET, step - 2), now)).toBeNull();
    expect(matchTotp(RFC_SECRET, totpCode(RFC_SECRET, step + 2), now)).toBeNull();
  });

  it('rejects malformed codes', () => {
    for (const bad of ['', '12345', '1234567', 'abcdef', '12 345', '١٢٣٤٥٦']) {
      expect(matchTotp(RFC_SECRET, bad, 1_700_000_000_000)).toBeNull();
    }
  });

  it('generates 160-bit secrets and a well-formed otpauth URI', () => {
    const s = generateTotpSecret();
    expect(base32Decode(s)).toHaveLength(20);
    const uri = otpauthUri({ issuer: 'ELAN', account: 'a@b.test', secret: s });
    expect(uri).toMatch(/^otpauth:\/\/totp\/ELAN:a%40b\.test\?/);
    expect(uri).toContain(`secret=${s}`);
  });
});

describe('SecretBox', () => {
  const box = new SecretBox(randomBytes(32));

  it('round-trips and is non-deterministic', () => {
    const a = box.seal('JBSWY3DPEHPK3PXP', 'user_mfa:1');
    const b = box.seal('JBSWY3DPEHPK3PXP', 'user_mfa:1');
    expect(a.equals(b)).toBe(false);
    expect(box.open(a, 'user_mfa:1')).toBe('JBSWY3DPEHPK3PXP');
  });

  it('refuses a ciphertext moved to another owner, a tampered one, or the wrong key', () => {
    const sealed = box.seal('secret', 'user_mfa:alice');
    expect(() => box.open(sealed, 'user_mfa:bob')).toThrow();
    const tampered = Buffer.from(sealed);
    tampered[tampered.length - 1]! ^= 1;
    expect(() => box.open(tampered, 'user_mfa:alice')).toThrow();
    expect(() => new SecretBox(randomBytes(32)).open(sealed, 'user_mfa:alice')).toThrow();
  });

  it('keyed hashes are deterministic, key-dependent and domain-separated', () => {
    expect(box.keyedHash('d', 'x').equals(box.keyedHash('d', 'x'))).toBe(true);
    expect(box.keyedHash('d', 'x').equals(box.keyedHash('e', 'x'))).toBe(false);
    expect(box.keyedHash('d', 'x').equals(new SecretBox(randomBytes(32)).keyedHash('d', 'x'))).toBe(false);
  });

  it('rejects a key of the wrong length', () => {
    expect(() => new SecretBox(randomBytes(16))).toThrow();
  });
});
