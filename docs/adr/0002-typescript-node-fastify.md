# ADR-0002: TypeScript, Node.js 22, Fastify, Zod
Status: Recommended (reversible early, costly later). Awaiting owner acknowledgement.
Context: Spec requires strong typing, validation, OpenAPI, and a mobile-first web/PWA frontend. A single language across backend and the planned React/PWA frontend keeps the team small.
Decision: TypeScript (strict, `noUncheckedIndexedAccess`), Node 22, Fastify 5, Zod for request validation.
Alternatives: Django/Python, Go, NestJS. Not chosen: familiarity of the stack with the existing React repos on this account and ecosystem fit; no technical blocker for the others.
Trade-offs: Smaller framework than Nest; OpenAPI generation is still TODO (see Phase 1 report).
Security: Helmet headers, body limit, per-IP rate limiting, schema-validated input. Cost: free/OSS. Reversibility: medium.
