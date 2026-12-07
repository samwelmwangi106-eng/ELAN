# ADR-0006: Mail behind a port; production start blocked
Status: Decision needed from owner (provider selection).
Context: Invitations (and later verification and recovery) require email. No provider has been chosen or tested.
Decision: `Mailer` port with memory (tests) and console (development) adapters only. `loadConfig` throws if `NODE_ENV=production`, so a fake mailer can never silently run in production.
Needed: owner selects an email provider; a real adapter is built and tested; then the block is lifted.
