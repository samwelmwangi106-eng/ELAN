# Tenant-isolation model

A **legal business** is the tenant. One user may belong to several; they never merge (spec Part D.3).

## Layers (defence in depth)

1. **Database roles.** `elan_owner` owns the schema and runs migrations only. `elan_app` (used by the API)
   is `NOSUPERUSER NOBYPASSRLS`, owns nothing, cannot create objects or disable RLS, and has no `DELETE`
   anywhere. Column-level grants hide `password_hash`, lockout counters and token hashes entirely.
2. **Row-level security** on every table. Tenant tables carry `business_id` and compare it to
   `elan.current_business_id()`. `INSERT` policies use `WITH CHECK`, so a row cannot be written into a
   business other than the entered one. `business_id` is not an updatable column.
3. **Fail closed.** The context settings are transaction-local. If unset they are `NULL`, every comparison is
   `NULL`, and the app role sees and writes nothing.
4. **One gate.** `elan.enter_business()` (SECURITY INVOKER, so its membership lookup is itself under RLS)
   sets the business context only for an active member of an active business.
5. **Backend authorization.** `withBusiness` checks the role's permission from `permissions.ts`; denials are
   audited.
6. **Uniform failure.** Non-member access returns the same 404 as a nonexistent business, so ids cannot be probed.

## Narrow bypasses (SECURITY DEFINER)

Only where no tenant context can exist yet: `register_user`, `find_user_for_login`, `record_login_attempt`,
`authenticate_session`, `create_business`, `accept_invitation`. Each pins `search_path`, is revoked from
`PUBLIC`, and is granted only to `elan_app`.

## Rules for every future tenant table

- Add `business_id uuid NOT NULL REFERENCES legal_businesses(id)` and `UNIQUE (business_id, id)` so children
  can use composite foreign keys `(business_id, parent_id)`.
- `ENABLE ROW LEVEL SECURITY`, with SELECT/INSERT(WITH CHECK)/UPDATE policies on `elan.current_business_id()`.
- Grant only the columns the app needs; never `business_id` for UPDATE; never `DELETE`.
- Two guard tests in `tests/db-isolation.test.ts` fail the build if a `public` table lacks RLS or a table with
  `business_id` lacks RLS.

## Proof

`tests/db-isolation.test.ts` (raw SQL as `elan_app`) and `tests/api-isolation.test.ts` (direct API requests)
attempt direct ids, modified parameters, mass assignment, same-owner cross-business ids, removed members,
stolen invitations and concurrent interleaving. Mutation checks were run: disabling RLS, opening a policy,
skipping the membership check, removing the audit trigger and widening column grants each made tests fail.

## Platform-administrator privacy (Part E.5)

The administrator role `elan_platform` holds no privilege on any business table and cannot call tenant
functions such as `enter_business`; `tests/platform-admin.test.ts` checks this for every table, attempts raw
queries as that role, and checks the reverse (`elan_app` has nothing on platform tables). A guard test fails
if a new table is not classified as public-API or platform. Routine access is `elan.admin_directory` (owner
identity and status only). Private data is reachable only through a four-eyes, time-limited, justified grant,
audited in the platform trail and in the business's own trail. Mutation checks are listed in
`docs/phase-1-report.md`.

## Not yet covered

Customer-facing cross-seller reads and tenant tables beyond storefronts must each get the same treatment
when built.
