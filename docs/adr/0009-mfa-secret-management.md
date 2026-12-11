# ADR-0009: Two-factor secrets are encrypted with an application key; recovery codes are keyed hashes
Status: Recommended. Awaiting owner acknowledgement.
Decision: TOTP seeds are sealed with AES-256-GCM (key `MFA_ENCRYPTION_KEY`, ciphertext bound to the owning account via AAD). Recovery codes are stored only as HMAC hashes under the same key. TOTP codes are single-use per time step. Every failed attempt is counted before verification, and a correct password never resets the failure counter while a second factor is pending.
Known gap: no key rotation. Losing the key locks 2FA users out; leaking it together with a database leak exposes seeds. Keep it in a secret manager.
Alternatives: KMS envelope encryption (preferred once a cloud provider is chosen).
Reversibility: medium.
