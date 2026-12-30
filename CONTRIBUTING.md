# Contributing

Read [agent instructions](AGENTS.md) and the active scoped PRD, EDD and Test Design. Follow [local review](docs/engineering/review.md).

Use focused `codex/` branches from current origin/main. Conventional Commit subjects and PR titles are required. Sign commits and release tags; include the author's DCO sign-off with `git commit -S -s`. Signing and DCO are separate requirements; never downgrade either silently. Contributions use BSD-3-Clause and retain upstream notices.

Run `make tools hooks` and `make verify`. No GitHub Actions, runners or remote success publisher. Meaningful runtime changes require abuse/failure/recovery tests and disposable OpenBSD evidence. Leave PRs open for maintainer review. No live deployment or release is implied by development authorization.

Use the [GitHub workflow](docs/engineering/github-workflow.md) and [private Project](https://github.com/users/gonz0w/projects/5) for live work. Main is seeded; subsequent changes require PRs.

## Verification efficiency

Apply the [Suite verification profile](https://github.com/gonz0w/suite-standards/blob/90660522fc0bb07fb9ede04d999cae2527830541/docs/verification-efficiency.md)
to development here. Agent Temper owns workflow and evidence retention.
Time one already permitted `make check` from the root when investigating cost.
Record revision, host, elapsed time, cache state and outcome in the PR.

Separate the language requirement in `go.mod` from the compiler identity.
Review `tools/research-pins.json` and `tools/openbsd-verification-pins.json`
independently of the WAF dependencies in the module. Compare rule preparation
cost only with equivalent request decisions across reload and invalid input.
Keep OpenBSD lifecycle evidence separate.

Review `tools/pins.json` for checker archives and `tools/requirements-ci.txt` for
the development Python dependencies. No cross-checkout reuse is approved.
Archive pins alone lack independent proof of the installed files. Reject
a changed executable or supporting file even with an unchanged marker.
Before reuse require a protected, independently verified tree or rebuild
privately from verified inputs. Keep writable state private. Defer shared
storage until ownership, byte limits, expiry and cleanup are defined.
For Go scans require the exact official snapshot retrieved or revalidated
within 24 hours and meeting stricter local event cutoffs. A local read
never extends freshness. Leave the gate unmet if freshness is unknown.

Use `make check lint secrets` for source checks and keep `make verify`
for the complete local gate.
Adopt no additional selector. Unknown scope, policy or dependency changes
require the full applicable gates. A hold leaves the gate outstanding.
Check available host capacity before heavy work and wait if uncertain.
Keep the current implementation unless a like-for-like comparison shows
a useful gain with unchanged behavior and a tested fallback.
