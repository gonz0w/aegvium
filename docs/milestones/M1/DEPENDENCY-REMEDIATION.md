# Compatible dependency remediation

Scope: bounded M1-01/02/03 research under #13/#14/#15/#16. Read [M1 PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md) and [ADR-0003](../../architecture/adr-0003-research-advisory-refresh.md). No appliance adoption or external distribution.

| ID | Acceptance |
| --- | --- |
| DR-01 | Review exact selected-version/module-sum/VCS-origin deltas and every changed target legal file before pin adoption. Keep direct candidate/rules/toolchain pins and module-path sets unchanged. Preserve incompatible staging evidence and explicit residuals. |
| DR-02 | Fresh symbol scans including tests for both modules on host and OpenBSD/amd64 source targets. Scanner config, complete module SBOM and loaded version identities must match; failures, truncated scans, unreviewed IDs or increased reachability reject admission. Require no reachable-symbol IDs; retain CEL package-only and OpenPGP module-only findings. |
| DR-03 | Host Go tests/vet/race, OpenBSD cross-builds and make verify pass. Native OpenBSD repeats retain all 163 ordinary controls, forty exact connector wire rows/twenty-two reload observations, forty-two companion paths, three concurrency/reload phases and seven startup rejects. No changed expected semantics, skipped failures or fallback. |
| DR-04 | Compile the refreshed connector offline as UID 32767 using the reviewed SDK/export. Require compiler/source/output/install/execution identities, patch/reboot/access gates, unchanged source/base and complete owned socket/server/daemon/VM teardown. Separate cross-built ordinary/companion controls from native-built connector evidence. |

The existing [connector build](CONNECTOR-NATIVE-BUILD.md) fixes build/guest limits at 3000/3600 seconds before launch. Run `python3 tools/native-engine.py --lab-proxy --connector-comparison --connector-source-build` to combine separately admitted companion paths and native-built connector checks in one owned guest. Ordinary engine/checker/companion executables are host cross-built controls in this profile. Use synthetic traffic only; no installed services or external backends. Freeze tracked source throughout the run. Historical failed HTTP pipelines, half-close admission and checker findings stay unchanged.

Compatibility means unchanged admitted fixture outcomes, not complete Caddy server/TLS/identity, every protocol, full CRS, load/soak qualification or exploitability assessment. A zero-symbol scan is scoped to the loaded source/call graph and current advisory database. Remaining CEL/OpenPGP findings, full server comparison, frontend trust, original installed lineage and distribution obligations continue to block adoption.

Rollback restores both go.mod/go.sum files, the loaded legal inventories and advisory policy together from the parent revision, removes the new gate if necessary, and rebuilds/repeats verification in the isolated lab. Keep the previous advisories visible; rollback is not remediation. Retain new and old source-bound observations separately.

## Observed result

[Receipts](../../../research/native/dependency-remediation-observations.json) bind signed runtime `aa1b78379210ff96af238bb808f796b8e241e868`, owned run `f283466a-6cc4-4148-b0c2-b60962c30076`, 104 runtime fingerprints and native connector output `e2aa252915117eead0fa0562496f4db460a9a69893804aa1be6d2c229e1e490a`. DR-01–04 scoped controls pass: exact graph/legal review, four complete advisory scans, 76 local checks, host tests/vet/race/cross, unchanged 163 ordinary/42 companion/3 load/7 startup and 40 wire/22 reload semantics, and offline nonroot native connector build. Its 5561-member private export matches the canonical archive manifest and 203 reviewed legal copies. Authenticated patches/reboot/bootstrap revocation, source/base and owned teardown pass without escalation. Build stage including SDK setup/install: 1891.109 seconds, unchanged 3000/3600-second limits.

This single native run uses host-cross-built engine/checker/companion controls and a native-built comparator; it does not reattribute older native compilation to refreshed pins. Seven prior symbol IDs are absent; CEL package-only and OpenPGP module-only findings persist. The incompatible staged attempt and host sandbox socket failure are retained separately; unchanged host tests pass after listener permission. No expected fixture semantics change or appliance/distribution acceptance follows.

## Stock comparison exception for #164

[ADR-0003](../../architecture/adr-0003-research-advisory-refresh.md#approved-caddy-patch-and-connector-graph)
records the owner-approved Caddy patch and graph changes. DR-01 requires
reviewing each changed path, version, origin, checksum and target notice for
this selection. DR-02–04 and the configured-server expectations still apply.
Historical counts and residuals above belong to their original selections.
