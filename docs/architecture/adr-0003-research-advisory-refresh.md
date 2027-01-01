# ADR-0003: remediate compatible research dependencies

Status: bounded research decision for review; appliance adoption withheld.
Date: 2026-10-14. Parent: #13/#15 and [ADR-0002](adr-0002-isolated-connector-comparison.md).

The existing connector comparison reports seven advisory IDs with reachable-symbol traces, one additional imported-package ID and one module-only ID. The companion reports five module-only x/net IDs. Preserve those historical observations, then refresh the compatible transitive versions in both isolated research modules before repeating the admitted controls.

Use x/net v0.60.0 and the OpenTelemetry log family v0.21.0. The [reviewed refresh manifest](../../research/dependency-refresh.json) records all thirteen selected-version changes, checksum-database archive/module sums, exact VCS origins and legal-file hashes. Eleven changed versions contribute target packages; x/mod and the upstream logtest module are selected but not loaded. There are no new module paths. All 203 target legal-file contents remain unchanged, including existing MPL/NOTICE/PATENTS obligations. This authorizes private unmodified research builds only; distribution review remains separate. Coraza v3.8.1, CRS v4.25.0, coraza-caddy v2.6.2, Caddy v2.11.4 and Go 1.27.2 remain fixed.

This decision supersedes ADR-0002's unchanged-companion restriction only for the reviewed transitive refresh. Both research modules remain isolated. The full selected graphs retain 520 connector and 41 companion entries including their main modules; these include unloaded test/build inputs and are not runtime SBOM counts. The companion changes seven selected versions, with three appearing in its explicit requirements; its prior x/crypto selection was v0.55.0 rather than the connector's v0.56.0.

The initial ignored staging attempt deliberately tested CEL v0.30.0, the reported fix. It fails package loading because Caddy v2.11.4 supplies Interpretable values to the changed NewCall API. Updating only the affected OpenTelemetry modules also fails against older HTTP/stdout log exporters; the compatible selection moves those log exporters together. Retain the failed attempt's hashes and reason. A package-loading failure is not a completed advisory scan.

Keep CEL v0.28.1's imported-package finding explicit. A compatible Caddy/connector upgrade needs its own source/behavior review; do not patch upstream code, weaken scanner coverage or claim this batch resolves it. The deprecated x/crypto/openpgp advisory has no reported fixed version and remains module-only because that package is not imported. Neither residual is accepted for appliance adoption.

Add a local advisory gate that compares the scanner's module SBOM with independently loaded host/target package graphs, rejects incomplete/failed scans and new or more reachable findings, and reports the narrowly recorded residuals. Zero findings must follow complete graph admission rather than scanner exit status. Its exceptions allow this research regression check to run; they do not approve a security release.

Repeat host tests/vet/race/cross-builds, the exact native connector wire/reload matrix, ordinary engine controls and actual relayd/companion paths. Bind fresh output identities separately from older native compilation. Native compilation of the refreshed connector uses the existing offline unprivileged profile and unchanged predeclared limits. [Qualification and rollback](../milestones/M1/DEPENDENCY-REMEDIATION.md) define acceptance. No fixture policy or expected status/backend effect changes are authorized by this decision.

Rollback restores the previous module files and reviewed inventory from the parent revision, then rebuilds and repeats checks. That restores known-vulnerable research pins, so retain isolated lab restrictions and the explicit findings. Preserve all historical evidence; no service, product graph, installer or live network changes here.

## Stock research refresh for #164

The owner authorized a scoped transitive refresh after the published advisory
gate rejected the x/net v0.60.0 selection on `40112d0`. Select v0.64.0, the
highest minimum fix reported for that module. [The stock delta](../../research/stock-dependency-refresh.json)
records archive and module checksums, upstream revision identities and prior
versions for both research graphs. The engine changes eight selected versions
and the connector changes nine. Both retain their original module paths.
Six changed modules supply OpenBSD connector packages. Their LICENSE and
PATENTS files are byte-identical to the reviewed copies. All 204 target legal
files were rechecked. Existing private use and distribution limits apply.

Both engine dependency checks passed during staging. Connector host admission
still failed, including the direct Caddy pin and the JOSE v3 dependency.
The connector target check and guest run were withheld. This intermediate
selection cannot qualify the comparison. Preserve the original policy limits
and require DR-02–04 on the final candidate. To roll back, restore the module
files and inventories from `40112d0` together and retain its failed gate.

### Approved Caddy patch and connector graph

For #164 the owner also approved replacing the direct Caddy pin within
2.11.x and reviewing changed module paths. This supersedes only those DR-01
restrictions for this comparison. Keep the Coraza, CRS, adapter and toolchain
pins, fixture expectations and published advisory thresholds unchanged.

Choose Caddy v2.11.9, the current patch in the approved line. The minimum
v2.11.5 also passed staged vet but omits subsequent patches. The initial
v2.11.9 selection with go.step.sm/crypto v0.92.0 failed vet because Smallstep
certificates v0.30.2 still expects the JOSE v3 API (log SHA-256
`2b467edd715c2327a159c10881a855ba6c53cfdb56076737eb4b8479cc7ee77a`).
Select certificates v0.31.0 with crypto v0.95.0 and JOSE v4.1.9. Use the
compatible OpenTelemetry v1.47.0 SDK and compress v1.20.2. The connector
selects x/net v0.65.0 while the separate engine remains on v0.64.0.

The manifest's second step compares the staged connector selection above
with 567 selected entries including main. It records 222 updates, 54 additions
and seven removals. Four unloaded modules lack proxy origin metadata. Their
revisions were resolved from upstream tags or pseudo-version commits via the
GitHub API. Preserve checksum-database identities for all changes.

The [target inventory](../../research/coraza/connector-dependencies.json)
contains 155 third-party modules and 205 legal files. Loaded packages drop
JOSE v3, github.com/google/cel-go and go.yaml.in/yaml/v2. Add cel.dev/cel-go
and whatwg-url (Apache-2.0), bitset, go-urlpattern and httpsfv (BSD-3-Clause).
Keep the changed MySQL AUTHORS and nested cryptobyte BSD license and PATENTS.
No external distribution approval. Staged host and target checks for both
graphs report zero IDs. The earlier exceptions remain exact-version bounded.
Revert both steps together to restore the previous blocked selection.

The [Git revision index](../../research/stock-git-revisions.json) maps each
archive sum in the stock delta to its exact upstream commit. The initial
combined manifest triggered 249 Sourcegraph token warnings on public Git
object IDs. All flagged fields were checked against repository or upstream
revisions. The separate index preserves all identities without scanner changes.
