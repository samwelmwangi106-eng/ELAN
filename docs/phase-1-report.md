# Phase 0 + Phase 1 (first vertical slice): acceptance report

Status vocabulary follows spec Part B.2: Designed / Implemented / Tested / Verified / Production-ready.
**Nothing here is Production-ready.** Evidence below was produced by running the commands shown.

## Evidence

| Check | Command | Result |
| --- | --- | --- |
| Type check | `npm run typecheck` | clean |
| Lint | `npm run lint` | clean |
| Dependency audit | `npm ci` | 0 vulnerabilities reported |
| Test suite | `npm test` against PostgreSQL 16.15 | **4 files, 115 tests, 115 passed** |

Tests build a throwaway `elan_test` database from the real migrations on every run and connect as the
restricted `elan_app` role, so they exercise the same privileges as production.

### Isolation mutation checks (re-run independently for this report)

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
- Guard tests that fail the build if any `public` table lacks RLS.

## Not implemented (required by the spec, still open)

- Email verification flow (the column exists; nothing sets it).
- Two-factor authentication and step-up verification for sensitive actions (Part E.2).
- Password and account recovery.
- Customer phone OTP and customer accounts (Part E.1).
- Platform Administrator environment and administrator privacy enforcement (Part E.4-E.5).
- Branches (Part D.5) and the verification workflow (Part Q); only the foundations are in place.
- OpenAPI documentation and idempotency keys (Part X.3).
- Structured logging beyond Fastify defaults, metrics, error tracking, correlation IDs (Part X.6).
- A real mail adapter. Only `memory` and `console` exist and ADR-0006 blocks production use of them.
- Everything in Phases 2-8.

## Known limitations and risks

- CI is defined in `.github/workflows/ci.yml` but has **not yet run on GitHub**. The suite has only been run
  in a local PostgreSQL 16 here.
- No load, concurrency-at-scale or penetration testing has been done.
- Invitation delivery is by the console adapter, so invitations cannot yet reach a real inbox.
- Subscription prices, transaction fees and plan limits are untouched, as the spec requires.

## Recommended next step

Finish Phase 1 before starting Phase 2: email verification, TOTP two-factor and recovery, then the Platform
Administrator environment with privacy enforcement, each with the same mutation-checked isolation tests.
