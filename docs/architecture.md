# ELAN architecture baseline (Phase 0)

Status: baseline for Phase 0/1. Facts below describe what exists in code today; anything not yet built is under "Roadmap".

## Stack (see ADRs)

| Concern | Choice | ADR |
|---|---|---|
| Shape | Modular monolith, single deployable | 0001 |
| Language / runtime | TypeScript (strict), Node.js 22 | 0002 |
| HTTP | Fastify 5 + Zod validation | 0002 |
| Database | PostgreSQL 16, forward-only SQL migrations | 0003 |
| Tenant isolation | Row-level security + request-scoped context | 0004 |
| Passwords / sessions | Argon2id, opaque hashed bearer tokens | 0005 |
| Email | `Mailer` port; only memory/console adapters exist | 0006 |

## Bounded modules (`src/modules`)

| Module | Owns | State |
|---|---|---|
| `identity` | users, passwords, sessions, login lockout | implemented (email+password, email verification, TOTP 2FA, recovery, step-up) |
| `tenancy` | legal businesses, memberships, roles, invitations, permission matrix | implemented |
| `storefront` | storefronts (first tenant-owned aggregate) | create/read/update; lifecycle transitions not yet |
| `audit` | append-only audit trail | implemented |
| `catalogue`, `inventory`, `checkout`, `payments`, `fulfilment`, `pos`, `billing`, `crm`, `reporting` | Phases 2-8 | not started |
| `platform-admin` | administrator identity, 2FA, directory, suspension, exceptional access, platform audit | implemented (separate API surface and DB role, ADR-0007) |

Rules: modules talk through their exported service functions; no module reads another module's tables
directly except through the tenancy gate; external systems (payments, mail, couriers, WhatsApp) sit behind
ports so the domain never imports a provider.

## Request flow

1. `requireAuth` hashes the bearer token and calls `elan.authenticate_session` (checks revoked, absolute
   expiry, idle expiry, disabled account).
2. Business routes call `withBusiness(db, actor, businessId, permission, fn)`.
3. `Db.tx` opens a transaction, sets `elan.user_id`, calls `elan.enter_business(id)` (the database verifies
   an active membership in an active business), then the backend checks the role's permission.
4. `fn` runs in that same transaction. Every query is confined by RLS to that business.
5. Commit/rollback discards the context (`set_config(..., is_local => true)`).

## Environment configuration

All configuration comes from environment variables validated by Zod at startup (`src/config.ts`); see
`.env.example`. The app refuses to start with invalid config. **Production start is deliberately blocked**
until a real mail adapter exists (ADR-0006).

## Testing and CI

`npm test` bootstraps a fresh `elan_test` database, runs every migration, and executes the suite against it
(Vitest). CI (`.github/workflows/ci.yml`) runs typecheck, lint, `npm audit --audit-level=high` and the tests
against a PostgreSQL 16 service container.

## Roadmap

Phases 2-8 follow `docs/product/ELAN-master-instruction.md`. Open items for Phase 1 are listed in
`docs/phase-1-report.md`.
