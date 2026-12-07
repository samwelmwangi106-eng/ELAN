# ADR-0003: PostgreSQL 16 with forward-only SQL migrations
Status: Recommended. Awaiting owner acknowledgement.
Context: Transactional commerce with strict tenant isolation; spec asks to evaluate row-level security.
Decision: PostgreSQL 16. Plain SQL migrations (`db/migrations/NNNN_name.sql`), each in one transaction, checksummed in `schema_migrations`, guarded by an advisory lock. Editing an applied migration fails. Migrations run as `elan_owner`; the app runs as `elan_app`.
Alternatives: ORM-managed migrations (hides RLS/grants, which are central here).
Trade-offs: Hand-written SQL; full control of policies and grants. No automated down-migrations: rollbacks are new forward migrations plus backups.
Security: Least-privilege roles. Cost: managed Postgres needed in production (not yet selected). Reversibility: low (data model foundation).
