# ADR-0005: Argon2id passwords and opaque hashed session tokens
Status: Recommended. Awaiting owner acknowledgement.
Decision: Argon2id (19 MiB, t=2, p=1). 256-bit random bearer tokens; only the SHA-256 hash is stored. Absolute (7d) and idle (24h) expiry, revocation, per-account lockout (5 failures / 15 min), per-IP rate limiting, constant-cost login for unknown emails, generic errors.
Alternatives: JWT (harder to revoke immediately, which the spec requires).
Not yet implemented (spec Part E): email verification, two-factor authentication, password recovery, step-up verification for sensitive actions, customer phone OTP. Until 2FA exists, owner accounts are not spec-compliant for production.
Reversibility: high.
