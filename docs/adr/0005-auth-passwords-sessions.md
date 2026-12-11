# ADR-0005: Argon2id passwords and opaque hashed session tokens
Status: Recommended. Awaiting owner acknowledgement.
Decision: Argon2id (19 MiB, t=2, p=1). 256-bit random bearer tokens; only the SHA-256 hash is stored. Absolute (7d) and idle (24h) expiry, revocation, per-account lockout (5 failures / 15 min), per-IP rate limiting, constant-cost login for unknown emails, generic errors.
Alternatives: JWT (harder to revoke immediately, which the spec requires).
Implemented since: email verification, TOTP two-factor, recovery codes, password recovery, step-up for sensitive actions (see ADR-0007 to ADR-0009). Not yet implemented: customer phone OTP.
Reversibility: high.
