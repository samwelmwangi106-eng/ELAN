# ADR-0004: Row-level security as the tenant-isolation mechanism
Status: Recommended. Awaiting owner acknowledgement.
Context: Spec forbids relying only on application-level filtering.
Decision: RLS on every table, transaction-local context (`elan.user_id`, `elan.business_id`), single gate `elan.enter_business()`, composite FKs for children, column-level grants. Details in `docs/tenant-isolation.md`.
Alternatives: Database-per-tenant (operationally heavy at expected scale), schema-per-tenant, app-only filtering (rejected by spec).
Trade-offs: Requires every request to run in a transaction with context; PgBouncer must use transaction pooling with local settings only (this design is compatible).
Security: Fails closed. Cost: small per-query overhead. Reversibility: medium.
