# ELAN

Digital Commerce & Storefront Management Platform: a Kenya-first, multi-tenant commerce SaaS.
Product specification: [`docs/product/ELAN-master-instruction.md`](docs/product/ELAN-master-instruction.md).

**Status: Phase 0 complete, Phase 1 vertical slice in progress.** See [`docs/phase-1-report.md`](docs/phase-1-report.md)
for exactly what is and is not implemented. This is not production-ready.

## Develop

Requirements: Node 22+, PostgreSQL 16.

```bash
npm ci
cp .env.example .env            # edit the passwords
npm run db:bootstrap            # creates roles elan_owner / elan_app / elan_platform and the database
npm run db:migrate              # applies db/migrations as elan_owner
npm run dev                     # API on :3000
npm run admin:bootstrap -- you@example.com   # one-time first Platform Administrator invitation (no HTTP route)
```

## Test

```bash
npm run typecheck && npm run lint
npm test    # needs a local PostgreSQL superuser; see tests/env.ts (ELAN_TEST_ADMIN_URL)
```

Tests build a throwaway `elan_test` database from the real migrations.

## Docs

[Architecture](docs/architecture.md) · [Tenant isolation](docs/tenant-isolation.md) · [ADRs](docs/adr/)
