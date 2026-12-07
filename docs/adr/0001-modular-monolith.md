# ADR-0001: Modular monolith
Status: Recommended (reversible). Awaiting owner acknowledgement.
Context: Spec Part X.1 directs a modular monolith unless evidence says otherwise. One small team, strong transactional needs (stock, payments).
Decision: One deployable with bounded modules (`src/modules/*`), clear service interfaces, and external systems behind ports.
Alternatives: Microservices (rejected: distributed transactions and operational cost with no current need).
Trade-offs: Simple transactions and deployment; requires discipline to keep module boundaries.
Security: One trust boundary to harden. Cost: lowest. Reversibility: modules can be extracted later along existing seams.
