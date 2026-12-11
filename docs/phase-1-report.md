# Phase 0 + Phase 1: acceptance report

Status vocabulary follows spec Part B.2: Designed / Implemented / Tested / Verified / Production-ready.
**Nothing here is Production-ready.** Evidence below was produced by running the commands shown.

## Evidence

| Check | Command | Result |
| --- | --- | --- |
| Type check | `npm run typecheck` | clean |
| Lint | `npm run lint` | clean |
| Dependency audit | `npm ci` | 0 vulnerabilities reported (as of the first slice; not re-run for the Phase 1 additions) |
| Test suite | `npm test` against PostgreSQL 16 | **7 files, 219 tests, 219 passed** |

Tests build a throwaway `elan_test` database from the real migrations on every run and connect as the
restricted `elan_app` role, so they exercise the same privileges as production.

### Isolation mutation checks (first slice; counts were out of 115 tests)

Each mutation was applied to a copy of the migrations, the full suite was run, and the files were restored
(verified identical afterwards).

| Mutation | Tests failed | Caught |
| --- | --- | --- |
| `storefronts` row-level security disabled | 12 / 115 | yes |
| `storefronts_select` policy changed to `USING (true)` | 7 / 115 | yes |
| `memberships_select` policy opened, explicit check in `enter_business` intact | 4 / 115 | yes |
| `memberships_select` opened **and** explicit membership predicate removed | 8 / 115 | yes (includes API-level cross-tenant entry) |
| Explicit `m.user_id = v_user` predicate removed from `enter_business` alone | 0 / 115 | **no, equivalent mutant** |

The last row is not a test gap. `enter_business` is SECURITY INVOKER, so its lookup already runs under the
`memberships_select` policy, which limits the caller to their own rows. The explicit predicate is a second,
independent layer; the fourth row shows that removing both is detected. A future change that moves
`enter_business` to SECURITY DEFINER would remove the policy layer, so keep the explicit predicate.

### Mutation checks on the Phase 1 security controls

Each mutation was applied to the migration or source, the relevant suite was run, and the file was restored
(verified identical afterwards). Every mutant below was caught.

| Mutation | Tests failed | Caught |
| --- | --- | --- |
| `admin_require`: session-has-proven-2FA check disabled | 1 / 45 | yes |
| `admin_require`: step-up freshness check disabled | 2 / 45 | yes |
| Four-eyes CHECK on exceptional-access grants removed | 1 / 45 | yes |
| Grant usable by an administrator other than the requester | 1 / 45 | yes |
| `admin_require`: permission membership check disabled | 1 / 45 | yes |
| `elan_platform` granted `SELECT` on `users` | 2 / 45 | yes |
| Owner-side sensitive-action gate disabled | 4 / 66 | yes |
| Owner-side step-up TTL ignored | 1 / 66 | yes |

These are targeted mutants, not a complete mutation-testing run. Several important controls (for example
TOTP replay protection, reset-token single use, session revocation on 2FA changes) are covered by tests but
have **not** been individually mutation-checked.

## Implemented and tested

- Modular-monolith skeleton (Fastify, TypeScript strict, zod validation), ADRs 0001-0006, architecture and
  tenant-isolation documents.
- PostgreSQL migrations (`db/migrations/0001-0003`), a migration runner and a role/database bootstrap script.
- Three database roles: schema owner, restricted app role (no `BYPASSRLS`, no `DELETE`, column-level grants),
  and SECURITY DEFINER functions only where no tenant context can exist yet.
- Row-level security on every table, fail-closed context, `WITH CHECK` on inserts, composite tenant keys.
- Owner email/password registration and login (argon2id), lockout counters, server-side sessions with
  idle and absolute expiry, session listing and revocation, "sign out other devices".
- Legal businesses with several members each, roles and backend permission checks,
  invitations, role changes, member removal, storefront records, append-only audit events with a trigger.
- Rate limiting on auth routes; security headers.
- Guard tests that fail the build if any `public` table lacks RLS, or is not classified as public-API or platform.
- **Email verification** (single-use hashed tokens, resend, verified email required to create a business or
  accept an invitation).
- **TOTP two-factor** (own RFC 6238 implementation checked against the RFC vectors; replay protection;
  AES-256-GCM sealed seeds; 10 single-use recovery codes stored as keyed hashes; attempt-counted login
  challenges; enrolment needs the password; changes revoke other sessions).
- **Step-up verification** for sensitive owner actions (legal identity, roles, admin invites, member removal),
  timed on the database clock.
- **Password recovery** (single-use hashed link, same response for unknown emails, all sessions revoked, an
  MFA code is also required for accounts that have 2FA).
- **Platform Administrator environment**: separate API surface (`API_SURFACE`), separate DB role with no
  privilege on any business table, invitation-only onboarding, mandatory 2FA enforced in the database, scoped
  permissions with no escalation, high-impact actions need a fresh 2FA, business directory limited to
  identity/status fields, suspension, four-eyes time-limited exceptional access (audited in the platform trail
  and visible in the business's own trail), append-only platform audit.

## Not implemented (required by the spec, still open)

- Customer phone OTP and customer accounts (Part E.1).
- Administrator 2FA reset / recovery-code regeneration (an administrator who loses their device cannot
  self-recover; there is no break-glass procedure yet). Subscription status in the directory.
- `MFA_ENCRYPTION_KEY` rotation (a single key is supported; losing it locks 2FA users out).
- Branches (Part D.5) and the verification workflow (Part Q); only the foundations are in place.
- OpenAPI documentation and idempotency keys (Part X.3).
- Structured logging beyond Fastify defaults, metrics, error tracking, correlation IDs (Part X.6).
- A real mail adapter. Only `memory` and `console` exist and ADR-0006 blocks production use of them.
- Everything in Phases 2-8.

## Known limitations and risks

- CI is defined in `.github/workflows/ci.yml` but has **not yet run on GitHub**. The suite has only been run
  in a local PostgreSQL 16 here.
- No load, concurrency-at-scale or penetration testing has been done.
- Verification, reset and invitation mail is sent best-effort through the memory/console adapter (no outbox, no retries), so none of it can reach a real inbox yet.
- Invitation delivery is by the console adapter, so invitations cannot yet reach a real inbox.
- Subscription prices, transaction fees and plan limits are untouched, as the spec requires.

## Recommended next step

Phase 1 scope requested by the owner (email verification, two-factor, recovery, Platform Administrator
environment) is implemented and tested, with the gaps listed above. Before Phase 2: run CI on GitHub, add a
real mail adapter, and decide the administrator break-glass procedure. Then begin storefront and catalogue work.
