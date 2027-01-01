# Capability roadmap

No delivery dates. Later phases are planning outcomes until scoped reviewed PRD/EDD/Test Design admits implementation. Component completion never accepts its phase.

## M0 — Repository and research foundation

- Rename and reconcile the Nomvium development foundation
- Establish the private issue and acceptance roadmap
- Review the product and native research baseline

## M1 — Native stack and connector qualification

- Characterize pinned Coraza request/body interruption semantics
- Define and provision a disposable native OpenBSD research profile
- Review engine rules and connector dependency provenance
- Reproduce the engine and candidate connector builds on OpenBSD
- Compare relayd plus Go integration with an existing Coraza connector
- Characterize HTTP parser disagreement and bypass risks
- Qualify a pinned CRS release against the selected native candidate
- Review connector and privilege-boundary adoption ADR

Bounded checker work: [readiness/forwarding study #73](https://github.com/gonz0w/aegvium/issues/73) has a [proposed packet](M1/READINESS-WIRING.md). The merged signal/account comparison does not adopt the checker or close the separate plain-process attribution issue #69. Broad native, parser, sender and lineage gates remain intact.

## M2 — Inline enforcement and backend isolation

The [proposed M2 packet](M2/README.md) and paper TLS-ownership comparison refine
these existing outcomes. Architecture/implementation adoption and native acceptance
remain open; affected security/traffic/advisory validation stays paused.

- Review the bounded enforcement implementation packet
- Implement allowlisted routing and deny unknown hosts
- Qualify ingress TLS and trusted client identity
- Implement complete admitted request inspection and bounded bodies
- Qualify startup reload crash and management-absent enforcement
- Complete independent native enforcement and bypass acceptance

## M3 — Policy operations and recovery

- Review policy update and operational recovery design
- Qualify pinned rules updates rejection and known-good recovery
- Provide bounded explainable application exclusions
- Qualify redacted bounded audit and health evidence
- Review authenticated CLI and optional BSD Classic console scope
- Complete native rule-operation drift and recovery acceptance

## M4 — Appliance packaging and BootWeave integration

- Review packaging and generic installer boundary
- Build reproducible verified OpenBSD appliance payloads
- Integrate through the accepted BootWeave extension contract
- Qualify appliance upgrade export restore and rollback limits
- Complete disposable media install reboot and uninstall acceptance

## M5 — Stability and personal-use candidate

- Freeze the complete private qualification candidate
- Qualify combined abuse load and failure isolation
- Complete a combined seven-day native stability soak
- Review usability and explicit private candidate acceptance

## Later — Optional behavioral protection and additional protocols

- Review CrowdSec native package parser remediation and privacy fit
- Research response inspection streaming upgrades and HTTP versions

## Suite service reuse

At milestone entry, check existing Suite services and planned capabilities before
building a parallel implementation. Prefer qualified reuse. Record any gap, local
fallback and recovery test in the owning issue. Preserve standalone operation and
all native gates.

- [#19](https://github.com/gonz0w/aegvium/issues/19) Reuse Vectivium for frontend TLS and routing. Keep mandatory inspection and forwarding decisions here. Test inspector loss and origin isolation without a bypass. This grants no AWS WAF equivalence.
- [#21](https://github.com/gonz0w/aegvium/issues/21) Distinguish authenticated Vectivium peers from application principals. Require the application to verify individual authority through any future gateway. Refuse untrusted identity headers.
- [#41](https://github.com/gonz0w/aegvium/issues/41) Compare the bounded H1 profile with Codevium binary uploads. Require separate admission for larger bodies, streaming or delegation. Verify content identity, errors and revocation before expanding the route.
