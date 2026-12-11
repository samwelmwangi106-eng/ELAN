# ADR-0008: Sensitive owner actions require 2FA and a recent step-up
Status: Recommended. Awaiting owner acknowledgement.
Decision: `SENSITIVE_PERMISSIONS` (legal identity changes, role changes, admin invitations, member removal) pass through one gate in `withBusiness`. The actor must have 2FA enabled and have proven a factor within `STEP_UP_TTL_MINUTES`, measured on the database clock. Failures are audited as `step_up.required`.
Alternatives: gate per route (easy to forget one).
Reversibility: high.
