# Agent instructions

Start with [project policy](PROJECT.md), the pinned
[Agent Temper method](.agent-temper/METHOD.md#start-here), [README](README.md),
[CONTRIBUTING](CONTRIBUTING.md) and the owning GitHub issue/discussion. Read the
active scoped PRD/EDD/Test Design before editing. Use the
[task context](docs/engineering/agent-tasks.md) for compact packets and commands.

## Work and authority

- Follow the [GitHub workflow](docs/engineering/github-workflow.md), including
  the [central delivery contract and local WIP rules](docs/engineering/github-workflow.md#backlog-delivery).
  GitHub owns live scope, priority, dependencies and continuation. Inspect open
  PRs and unblocked Ready issues; keep issue state, native blockers and Project
  fields consistent. No new custom architecture batch without owner approval.
- The 2026-10-11 authorization covers foundation, rename, tracking and bounded
  research, not runtime adoption. Nontrivial runtime implementation requires
  scoped reviewed design or explicit bounded research authorization.
  Do not deploy, enable services, merge, release or modify live networks without
  authorization.
- Do not spawn agents unless the user explicitly requests parallel agent work.
  When authorized, use the [selected Codex profile](.agent-temper/profiles/codex.md)
  under [project routing limits](PROJECT.md#codex-routing). Routing grants no
  permissions, concurrency or native authority. The lead owns tracker and
  integration work, verifies evidence and retains separate final review.

## Product boundaries

- OpenBSD is the runtime target; host checks and cross-builds are tooling evidence
  only. Keep WAF on a separate VM behind EdgeWall. Use disposable isolated
  systems for native tests; never test against live gateway, storage or applications.
- Prefer base tools and Go standard library; new dependencies require license and
  provenance review and an ADR.
- Apply the [product independence and installer boundary](https://github.com/gonz0w/suite-standards/blob/5b5a36ea63989357c62eba132bec6f59c9e4f1e3/docs/standards.md#product-independence-and-bootweave-boundary):
  BootWeave owns the external generic installer; no product dispatch in BootWeave
  or runtime dependency on it. Aegvium owns its payload, runtime policy, product profiles,
  setup/commissioning code and usage instructions. Do not invent its extension schema.

## Verify and deliver

- [Local review](docs/engineering/review.md) requires signed Conventional
  Commits, matching author DCO, `codex/` topic branches, local `make verify` and
  applicable focused checks. Never disable signing silently. Leave post-bootstrap
  PRs open for Cam. No Actions, runners or hosted success publishers.
- Track requirements, tests, native evidence, compatibility and rollback
  separately; a build or attack-string demo is not OWASP Top 10 coverage.
  Preserve native acceptance, the mandatory [four-second shutdown target](docs/architecture/adr-0011-inspector-owner-containment.md)
  and reviewed activation gates.
- Keep credentials, TLS private keys, production traffic and private inventories
  out of Git/evidence. Follow [security validation and access](docs/engineering/review.md#security-validation-output-and-access):
  concise statuses, counts and hashes, not raw fixtures; respect notices, stop and record
  affected validation as blocked, and continue independent ordinary engineering.
  Never seek broader cyber access or hide/repackage restricted work to bypass
  a safeguard.
- Follow [storage gates and retention](docs/engineering/storage.md) before
  substantial output, including external run roots and concurrent demand.
  Preserve source, current work, canonical inputs and backing chains; no broad purge.
