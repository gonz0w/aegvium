# Offline native connector build

Status: CB-01–04 bounded native fixture build/execution complete pending PR review under existing #14/#15, following merged #97; appliance adoption withheld.

CB-01 (PRD): close the connector fixture's host-build/native-execution gap by compiling the unchanged pinned comparison module offline as nobody on OpenBSD. Execute that exact installed output through all forty wire rows and twenty-two reload observations. Keep the 163 ordinary engine cases as a separately identified cross-built control; previous engine/checker/CLI native compilation retains its own evidence. No dependency update, full Caddy server or product adoption.

CB-02 (EDD): verify the existing reviewed target graph and legal-file hashes and revalidate cached module source with `go mod verify`. Copy an explicit connector source allowlist to independent staging, vendor offline and preserve reviewed license/NOTICE files in the private archive. Reject symlinks/nonregular inputs, source/manifest drift and vendoring changes to admitted source. Record canonical complete export file-count/hash, target graph and notice counts without publishing vendor source/inventory. Use the previously pinned official Go 1.27.2 OpenBSD amd64 SDK. Root verifies archive hashes, owns immutable source/compiler, and installs only a successfully admitted native output as 0555 with independent hash verification. Build/execution UIDs and native output/install/execution hashes must agree; missing/failed native output never transfers a host fallback.

CB-03 (Test Design): host mutation tests reject source/SDK/manifest/build receipt/hash/UID drift, missing output, failed transfer/compile and any fallback in native mode. Verify the exported vendored target graph still matches the reviewed 152 third-party modules, and all reviewed legal-file copies match. Run make verify, focused Go/vet/race/cross and the unchanged comparison matrix. On the owned patched/rebooted guest, compile with CGO disabled, vendored mode, GOPROXY/GOSUMDB off, GOTOOLCHAIN local, telemetry off, two compile workers and a private cache. Require exact compiler version/OS/architecture, nonroot builder and actual executed binary receipts, then unchanged forty/22/163 semantics and independent cleanup/source/base/bootstrap/patch gates. Keep advisory findings and historical failed studies unchanged.

CB-04 (bounds/compatibility/rollback): the connector's 152-module graph is substantially larger than the prior 19-module engine graph. Before execution, define a separate cold connector profile: 3000-second compilation stage and 3600-second total guest ceiling, both fixed before launch and clamped by the shared deadline. CPU remains two vCPUs, RAM 2 GiB, QEMU file ceiling 4 GiB, restricted loopback SSH/no egress/no mounts. The supervisor accepts up to 3600 seconds for this explicit profile; legacy 900/1800-second modes retain their budgets and cleanup behavior. Do not extend a running deadline or reuse a stale host artifact after a failure. Preserve failures and actual timings; TCG timing is not production performance acceptance. `make research-native-connector-build` selects the new optional mode, while the cross-built comparison remains available separately. Rollback removes this source-build mode and retains prior evidence. Full server/TLS/trust/CRS/resources/lineage, advisory remediation and external distribution remain separate gates.

[Observed receipts](../../../research/native/connector-native-build-observations.json) confirm one offline native compile/run as UID 32767, exact compiler/source/output/install/execution identity and unchanged forty/22 API observations plus 163 cross-built ordinary controls. 100 runtime inputs and a 5,546-file canonical export manifest bind the result; the build stage including SDK verification/extraction and installation took 2498.392 seconds. Authenticated patches/reboot/bootstrap/source/base/teardown pass, as do 72 local checks and Go/vet/race/cross/export. Pins/advisories and all prior evidence remain unchanged; full server/trust/resource/lineage/adoption stays open.

### Stock connector build and execution (#14)

SCB-01. Apply CB-01–04 to one explicitly selected, isolated stock OpenBSD
7.9 amd64 snapshot. Use the current pinned Go 1.27.5 SDK, reviewed dependency
graph and independent vendored export. Only the exact combination of
`--official-baseline --connector-comparison --connector-source-build` selects
this connector profile. Reject mixed studies, injections, cross-only connector
selection and missing native output. No full server or external traffic.

SCB-02. Authenticate all 34 archives. For stock only, check the exact ordered
31 installed IDs after reboot using the same three fixed X-only exclusions as
the pre-reboot patch gate. Keep all 34 mandatory on the inherited profile.
Require 163 engine controls from a separately identified host cross-build.
Measure free space after those controls. Require 1,792 MiB on the separate
/home mount for the SDK, source, cache, temporary files and output, and
192 MiB on the filesystem serving /var for installation. These thresholds
are admission checks, not peak estimates. Refuse before build transfer on
low or unknown capacity. Use only a fresh fixed build directory under /home.
Preserve the inherited /var build path.

SCB-03. Recheck compiler and source identities, compile offline as UID 32767,
install root-owned mode 0555 and execute the same verified output as UID 32767.
Require all 40 comparison rows and 22 reload observations. Check the native
binary hash before and after execution. Preserve the 3,000-second compiler
ceiling and 3,600-second guest limit. A smaller remaining wall constrains
work and cannot extend either deadline. Test mixed modes, wrong patch
cohorts, capacity refusal, transfer and compilation failure, no fallback and
output identity. Require journal, source, disk and independent teardown gates.
Rollback removes the explicit stock selection and preserves prior evidence.
