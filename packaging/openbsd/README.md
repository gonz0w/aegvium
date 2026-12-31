# OpenBSD8.0 product package and commissioning source

Partial source delivery for [#23](https://github.com/gonz0w/aegvium/issues/23),
[#31](https://github.com/gonz0w/aegvium/issues/31) and
[#32](https://github.com/gonz0w/aegvium/issues/32). BootWeave supplies the installer. Aegvium tracks installed commissioning and service lifecycle evidence in [#33](https://github.com/gonz0w/aegvium/issues/33).

## Disposable #33 lifecycle package

`make offline33-package` is a separate OpenBSD 8.0 amd64 test build. It
selects `aegvium_offline33` for all four Go commands and `AEG_OFFLINE_33`
for the supervisor. Only this target emits `aegvium-offline-0.0.0.tgz`.
Use a clean source directory for each build. The default target and the
regular `source-package` service entry points remain closed. No environment
variable, installed file, command-line argument or peer message can activate
a regular package. This experiment does not qualify production service.

Use a fresh isolated VM without NICs, shared directories or other writable
disks. The supervisor checks the release, root identity and interface names
before it opens local control or consumes history. It requires lo0 and rejects
interfaces other than lo0, enc0 and pflog0. The only accepted commissioning
mode is bundled. The frontend compiler, inspector and backend parser pin
one route to IPv4 loopback. The frontend listens on 18443, CONTROL on 19443
and DATA on 19444. The synthetic backend address is 127.0.0.1 port 19445.
Keep the backend absent for lifecycle checks. There is no auto-start, PF
change, provisioning of live clients or connection to a real application.

Use `bundled_site(..., offline33=True)` with only that product package and
its authenticated stock closure. Sign the product and companion manifest
with a disposable lab identity. Keep the per-instance media private. Check
the signed site and boot ramdisk pins against the finished image and review
the exact image and fresh target before partitioning. BootWeave owns the
installation. Detach both media before the first installed boot.

Manually check the installed mode, start, both owner statuses, timed bundled
restart and shutdown on the same commissioned disk. The untimed successor
command stays disabled. Preserve original-child waits and the common
four-second cutoff. A pending STOP reply alone does not establish cleanup.
Keep failures and discard the isolated VM after evidence review. Rollback
uses fresh media and a new target, never an in-place history reset. The
idle component test and this package build cannot establish installed
lifecycle behavior or traffic handling.

## One benign exchange in a disposable VM

Use [the offline probe](../../tools/offline33smoke) only with a new
`aegvium-offline` instance. The regular package still refuses activation.
The probe never starts a service, changes a route or reads installed
appliance credentials. It accepts no destination, request or policy input.

Build from the reviewed source with the pinned toolchain. The tagged command
is absent from both package manifests. A cross-build only prepares a tool.

```sh
GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/run-contract-go.sh build \
  -trimpath -buildvcs=false -tags aegvium_offline33,aegvium_smoke_test \
  -o .tools/offline33-smoke ./tools/offline33smoke/cmd
```

1. In an isolated OpenBSD 8.0 amd64 builder, run `offline33-smoke prepare`
   as an unprivileged fixture user in a fresh private directory (0700).
   Keep it outside the checkout. Failures require a fresh directory.
   Each run creates distinct short-lived identities and one generation.
2. Pass only the 18 files under `instance/` to the existing offline site
   composer. Keep the four `probe/` files separate from the site, package
   and installer. They contain the synthetic origin key, its certificate
   and two verification roots. Keep both directories private. Never publish
   the resulting ISO. Use the signed media and fresh-target checks above.
3. For the separate data check, transfer only the verified probe executable
   and that instance's `probe/` directory to the disposable guest. Use an
   unprivileged fixture identity separate from both service users. Preserve
   0700 on the directory and 0400 on its four files, owned by that identity.
   Detach transfer media. Do not attach a network or share host directories.
4. After the isolated service is running, run `offline33-smoke check` from
   `probe/`. The tool binds one loopback origin, connects once to the fixed
   TLS frontend and requires a verified client role at the origin. It checks
   the expected public request fields and a fresh 128-bit response value.
   Both sides share a 15-second deadline. Run once more after restart.
   Keep the origin absent during timed shutdown measurements.
5. Retain only stage results, counts, source and artifact digests. Exit 77
   means the prerequisites failed. Record a failed check before retrying.
   After evidence review discard the private media and guest material.

A successful exchange alone cannot establish which inspection phases ran.
Correlate it with independent inspector and redacted record evidence for
[#22](https://github.com/gonz0w/aegvium/issues/22) and
[#28](https://github.com/gonz0w/aegvium/issues/28). The
[#23](https://github.com/gonz0w/aegvium/issues/23) service timing and
recovery gates remain separate. A test of the probe against a standalone
TLS fixture provides no installed WAF evidence.

### Isolate missing inspector diagnostics

For a separately authorized native check, build the component tests from
the same reviewed source as the offline package. Run them once as an
unprivileged fixture user in the isolated OpenBSD 8.0 amd64 builder. Keep
the test binary outside both package and installer. Use the pinned offline
module inputs and a fresh private working directory.

```sh
CGO_ENABLED=0 go test -count=1 -timeout=60s \
  -tags aegvium_transport_source,aegvium_engine_source,no_fs_access,aegvium_offline33,aegvium_smoke_test \
  -run '^TestOffline(DiagnosticFD|InspectionPhases)$' ./internal/bodyowner
```

The descriptor test checks one delivery through inherited fd 2 and refusal
of blocking datagrams and nonblocking streams. The phase test observes the
pinned engine's header and body phase results before one in-memory exchange.
Keep these component results separate from the installed probe.

On a newly commissioned offline instance, check the applicable syslog
destinations before and after each probe while its original owners remain
running. Record only counts and bounded numeric classifications. For one
clean exchange with fresh owners, expect one new `inspector-reported` event
with `qualified=0`, sequence and total 1, result 5 and flags 7. Require zero
loss, gaps, overwrites, invalid frames and pre-job uncertainty. Restart
creates new owners and resets the counters. A missing or ambiguous event
leaves delivery unverified. Never generate an extra request to flush it.

The regular [diagnostic format](../../docs/milestones/M2/LOCAL-STATUS.md) reports a
terminal outcome. It contains no individual phase attestations. Neither a
clean event nor the component test proves which phases ran for an installed
request. The offline instrumented build adds the following separate observation.

#### Phase order in the instrumented offline package

For [#22](https://github.com/gonz0w/aegvium/issues/22), require the actual
Coraza header and body phase returns before dispatch on the same installed
job. The worker records each existing LastPhase return once, comparing the
full integer before narrowing. Inside the existing exchange call it records
dispatch immediately before invoking ExchangeDataSource. The job owns three
bytes. Missing, repeated, extra or reordered observations cannot form a valid
triple. No observation influences admission, inspection or forwarding.

The worker copies the trace under the owner lock at terminal insertion.
The consumer snapshots it with the audit batch. Only sequence and total 1,
one event, result 5, flags 7 and zero loss or uncertainty can carry the
[offline envelope](../../docs/milestones/M2/LOCAL-STATUS.md). Subsequent jobs
are ineligible. There is no new worker, send, retry, timeout or request data.
The ordinary build has empty trace types. Its frame and shutdown rules stand.

Verify the installed image digests and original process identities across
each observation interval. Require new owners after restart. Each exchange
needs a new authenticated challenge response and matching copies of the
ordered observations below. Dispatch alone cannot establish delivery.
The observer checks inspector reports and cannot authenticate a dishonest
emitter. Evidence covers only this exact instrumented build. Roll back by
discarding the disposable instance after review and reverting instrumentation.
Retain failures and keep regular qualification separate.

#### Destination-aware readback for the offline fixture

The [read-only observer](../../tools/native/offline33-diagnostic.pl) is a
candidate for a separately authorized run. Keep it outside the package.
Its routing pin is the SHA-256 of `etc/syslog.conf` from the signed OpenBSD
8.0 amd64 base set's `var/sysmerge/etc.tgz`. Verify that pin against the
reviewed media. Priority 29 (daemon.notice) matches both `daemon.info` and
the notice selector for messages. The second messages rule covers other
facilities. An unknown configuration stops this check.

Use a fresh guest after probe media detachment. Before manual startup,
verify both owners are clean, both histories empty, the service disabled
and all four processes absent. Run the observer with base Perl now.
The prestart checkpoint binds both complete boot logs by identity, length
and digest. Reject prior Aegvium diagnostics, partial lines and NUL bytes.
A boot repeat marker may exist only in this verified stopped prefix.
Every subsequent interval, including startup, rejects all repeat markers.
Supply no arguments at this first checkpoint. At each subsequent checkpoint
pass the three values on the previous second output line as separate
arguments, unchanged and in order. Keep checkpoints private. Stop on any
failure, missing checkpoint or out-of-order stage. Never reset the baseline
or issue another request to obtain a result.

| Stage | Observation | Required new entries per file |
| --- | --- | --- |
| prestart | Verified stopped, before first start | 0 since log creation |
| begin | Both original owners verified, before first exchange | 0 since prestart |
| first | After first exchange, same owners still running | 1 |
| restart | New owners verified, before second exchange | 0 |
| second | After second exchange, same new owners still running | 1 |
| stopped | After final retirement and log settling, before guest halt | 0 |

Allow the fixed ten-second observation interval after each probe and
after retirement. Keep the independent owner identity, status and history
checks. The observer does not prove who emitted an event. Require the
final `END` and all six successful summaries. Each exchange needs one
clean line with `offline_steps=1,2,9` in each distinct file, identical
including the syslog prefix.
Never collapse duplicate lines within a file or across generations.
Rotation, prefix changes, repeat markers after prestart, unexpected counters, unequal
copies and extra records fail closed. Absence outside the observation
window and exactly-once sender behavior cannot be inferred.

At `c2f85e2` the first post-start check found an ambiguous log before
any probe. Readback found one repeat marker in messages. The run lacked
a stopped log checkpoint and cannot establish when that marker appeared.
Keep this failed result. If stopping early after one start, verify both
complete two-record histories separately. Cleanup cannot qualify a probe.

The earlier aggregate checker returned 1 twice at `bdeeb93`. Its retained
readback showed one identical copy per destination in each interval.
These observations motivate the candidate and remain failed checks.
Portable fixtures do not regrade that run or prove installed phase order.

## Compare staged payloads

The [OpenBSD 8.0 build comparison](BUILD-VERIFICATION.md) matched all 46
staged files. Package timestamps differed, so each archive needs its own hash.

For [#32](https://github.com/gonz0w/aegvium/issues/32), build the same target
twice from the same reviewed revision in separate clean native source directories.
Use the same architecture, authenticated toolchain, module inputs and stock
packages. Keep the regular and disposable targets separate. Stop both builders
before comparing. Leave both staging trees untouched and private.

From the root of that revision, use the pinned Go toolchain with downloads
disabled. Set `FIRST` and `SECOND` to the two source checkout directories.

```sh
env GOTOOLCHAIN=local GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off \
    go run -mod=readonly ./tools/comparepayload \
    "${FIRST:?}/packaging/openbsd/.source-package/root" \
    "${SECOND:?}/packaging/openbsd/.source-package/root"
```

A successful comparison prints the file count (currently 46) and a SHA-256
digest. Record both with the source commit, tree, recipe target, environment
and two build records. Preserve the first failure and investigate any mismatch
before signing. A second path alone cannot establish an independent build.

The tool checks the reviewed PLIST, declared modes, file membership, the rc
script against this checkout, and the three executable records in
`package.images`. It also compares the commissioner, service client and
notices. The digest covers the exact PLIST hash followed by sorted relative
paths, modes, sizes and content hashes. Build locations, timestamps and the
nonroot builder's identity are excluded. Intermediate directories outside
the PLIST have no package mode requirement.

Use only static build outputs under your control. This comparison checks staged
content. Archive bytes, installed ownership, package dependencies, provenance,
license review, signatures and native behavior require separate evidence.

## Check each regular archive

For the [two OpenBSD 8.0 amd64 builds](BUILD-VERIFICATION.md), set
`PAYLOAD` to the digest from the independent stage comparison and `A` and
`B` to the original unsigned packages. Use the reviewed checkout and
quiescent local files. The command reads the archives without extracting
or running any member.

```sh
sh tools/run-contract-go.sh run ./tools/comparepayload -archive "${PAYLOAD:?}" "${A:?}"
sh tools/run-contract-go.sh run ./tools/comparepayload -archive "$PAYLOAD" "${B:?}"
```

Each result must match the stage digest. Record both archive hashes
separately. The checker accepts the regular amd64 recipe only, including
the exact package name, HAProxy dependency, base library versions, description,
PLIST order, directory declarations, owner, group, modes and per-file hashes
and sizes. It accepts canonical decimal file timestamps. It limits each input
and the expanded tar stream to 128 MiB and rejects extra streams or members.
Changes to this packaging profile require review.

After signing **A**, keep the original and compare it to the signing output
in a separate file.

```sh
sh tools/run-contract-go.sh run ./tools/comparepayload -archive "$PAYLOAD" "$A" "${SIGNED_A:?}"
```

The signing step may add only the gzip comment flag and a nonempty comment
of at most 65,535 bytes. The checker reconstructs the unsigned hash in memory
and reports the hash of the actual signing output. Pairing B with signed A
must fail even when both builds have the same staged digest.

**Verify the signature separately with OpenBSD's native package tools and
the intended trusted key.** This comparison treats the comment as opaque.
It cannot establish authenticity, licensing, dependency closure or approval
to install. On failure, retain the original files and stop before using them.
No key, installer or service state changes during these checks.

Both the stage and archive checks compare the packaged Aegvium,
Vectivium and x/sys notices against the reviewed checkout. Two identical
builds with a superseded notice must fail. Use the original checkout for
historical evidence. See [offline package signing](SIGNING.md) for the
separate production key and signing procedure.

## Regular package recipe

`make source-package` is a fixed **native OpenBSD8.0** recipe for amd64/arm64.
Its default target refuses77. It requires a new private `.source-package`,
nonroot build, exact project Go version and independently authenticated local
source/tool/module inputs. Install the authenticated `haproxy-3.2.25` package
first so `pkg_create` can resolve its exact dependency from the local package
database. The recipe checks this before creating output. Module fetching and toolchain downloads are off.
It builds the existing real I, C supervisor S, frontend owner, commissioning and fixed service-client
source entries. The amd64 commissioner uses cgo for OpenBSD’s socket peer credentials. The Go source and C units
are the same runtime code, not package-specific refusal replacements.

The source archive is `.source-package/aegvium-0.0.0.tgz`. The native
architecture is recorded in the package metadata. `pkg_create -B` uses only the new
stage, `/usr/local` prefix, the literal PLIST/DESCR and
`-P net/haproxy:=:haproxy-3.2.25`. That identifies the selected default dependency,
not authenticated package bytes or its recursively resolved closure. No Vectivium
package is required. The recipe creates no account, credential, per-instance
state, account or autostart. It packages the fixed rc source asset without
enabling/starting it; no listener is opened and has no fetch/install/cleanup target.

PLIST installs the five executable paths root:wheel0555 and
`/usr/local/share/aegvium/package.images` root:wheel0444. Its fixed equality format
is `AEGBIN1` plus LF, then three LF-terminated lines in the order `inspector`,
`supervisor`, `frontend-owner`, each `name canonical-decimal-size lowercase-sha256`.
Inspector/frontend-owner keep the64MiB source cap; S keeps the1MiB source cap.
The manifest is bounded320 bytes and creates no signature or executable custody.
The commissioner itself belongs to the separately authenticated package, not a
self-authenticating manifest. Source notices are placed under
`/usr/local/share/doc/aegvium`; the fixed Go LICENSE/PATENTS and vendored x-library LICENSE/PATENTS are copied
from the same actual GOROOT used to build. Explicit versioned module notices use
that build environment’s actual GOMODCACHE: the19-module retained engine/CRS legal
inventory plus x/sys, including the separate CRS rules license and module patent
files. No recursive inventory/collector or guessed substitute notice is used; a
missing source notice aborts packaging. The jsonschema nested test-suite license
is outside the packaged runtime input. The [owner grant](../../internal/frontendowner/LICENSE.Vectivium)
covers the incorporated Vectivium portions. Rebuild all affected packages
and check the final artifact notices before distribution.

Go's CGO-off flag does **not** prove a static OpenBSD image. Base libc, the dynamic
loader, the C supervisor and actual HAProxy dependencies/SONAMEs still require
native dependency inspection and pkg_create/pkg_add metadata acceptance. The recipe requires exactly one regular, nonsymlink `/usr/lib/libc.so.*` in
the guarded native8.0 build environment, derives its actual `c.major.minor`,
and passes that quoted resolved spec to `pkg_create -W`. On amd64 it also resolves
base libpthread for the cgo commissioner. Missing/ambiguous or
nondecimal names refuse; no version is guessed. This base-libc declaration is
not complete staged-binary dependency/loader/SONAME closure evidence. Stock release/package trust
and product package trust must be bound separately; measured hashes are equality
only. The disposable handoff requires a separately signed package for its exact architecture.

## Fixed production commissioning ABI

The product entry is **`/usr/local/libexec/aegvium/commission` with no arguments**,
invoked by BootWeave’s authenticated package entry inside the target. The
OpenBSD 8.0 amd64 installer supplies a private Unix stream on descriptor 7.
The commissioner checks the installer kernel and root peer, requests the held
target with `G`, and receives a single directory descriptor with `T`. It verifies
that directory is the chroot on a local writable FFS with asynchronous mounts disabled, then
opens its placement root from that descriptor. The peer and target are checked
again before writing and after readback. Once placement and directory closes
succeed, the consumer sends `C` and requires BootWeave’s `C` reply within 30
seconds. A missing grant or acknowledgement exits 77. Standalone, arm64 and
cgo-disabled builds cannot acquire this installer grant.

On the trusted build host, `bootweave_profile.bundled_site` composes the private
site set using the merged BootWeave `tools.stock_site` module. Supply the exact
signed Aegvium package, the authenticated stock dependency archives and their
expected hashes, the pinned consumer public key tuple, the digest of the
packaged commissioning executable, and the instance file bytes listed below.
The profile selects `package-entry-v1` with an empty argument list and adds
root-owned 0700 directories and 0400 files under `aegvium.install`. The returned
archive contains per-instance TLS keys. Keep it on private per-instance media,
sign its digest in the companion manifest, and keep the archive out of logs.

The actual installer must continuously own **one fresh, never-started target** for
the bundled standalone appliance. Frontend and inspector share that image with
separate placement namespaces/runtime owners/principals. No second Vectivium
image is required. Both-target ownership/handoff applies only when the optional
external paired-image feature is selected. This command cannot establish either
lifetime from root status, absent paths, package equality or descriptor bytes.
Original installer/tool terminal cleanup and the actual once-only handoff remain
the owner’s responsibilities; a returned line cannot discharge them.

After independent stock/product package authentication and fixed package placement,
the owner binds the existing private input schema under **`/aegvium.install`**,
root:wheel0700. Its complete inventory is:

- `pair.snapshot`, root:wheel0400, canonical AGPAIR≤8192 bytes with nonzero
  generation. Bundled DATA requires AGPAIR2/M2-H1/3 and distinct CONTROL/DATA;
  AGPAIR1 remains CONTROL-only in the independent external profile.
- `frontend-mode`, root:wheel0400, exactly `bundled`+LF or `external`+LF.
- `roles/`, protected root-owned directory, containing exactly
  [the existing inspector/backend files and bounds](../../docs/milestones/M2/PRIVATE-BACKENDS.md).
  Files are root:wheel0400 in staging, then root:dedicated-inspectorGID0440.
  No credential/anchor issuer or automatic material generation is added.
- `frontend/`, bundled only, protected root-owned directory containing exactly
  `frontend-role`≤253, `frontend-listen`≤21, `public.pem`/`frontend.pem`≤81920 each,
  `inspector-root.pem`≤32768 and `server.der`/`client.der`≤16384 each, all0400.
  Role and canonical IPv4 listen text have no trailing LF. The helper compiles
  its own fixed DATA-only configuration; supplied config/owner binaries refuse.
  External mode requires this directory absent, never a fallback from a bundle.

There is no `expected`, payload archive, compiler source or image supplied to the
production entry. Package images are bounded/read twice/current-metadata checked
and matched to the independently authenticated package manifest before and after
placement. Each executable is hashed twice using a 32 KiB buffer so the installer
can verify large files within its data limit. Shared executables are never replaced by commissioning. A package hash
check does not qualify loader, update custody or native runtime behavior.

Only new `/var/db/aegvium`0700 and `/etc/aegvium`0755 may be created. Existing
state refuses; there is no reset, repair, import or recovery mode. The same
existing fixed `useradd` operation creates only the unique disabled-login
`_aegvium` principal and verifies its target account databases. Bundled mode
requires the separately installed package `_haproxy`604:604 identity with home
`/var/haproxy` and shell `/sbin/nologin`. The frontend configuration uses
`/var/empty` as its chroot; it does not
create or repair it. That retained numeric package expectation needs exact8.0
package/account/drop/chroot validation.

The commissioner reads the complete selected frontend input set, prepares its
configuration and initial records, and checks the bundled package account
before creating product state or the inspector account. It places the prepared
bytes and rechecks the bundled account after the inspector account is created.

The initializer shares `commission.InitialFiles` with the deterministic payload
encoder: `inspector.pin`, `pair.snapshot`, `launch.intent`,8192-byte AEGSEC1
`security.records` and128-byte AEGOWN1 `launch.state`, all root:wheel0600.
Together with the inspector executable those are the **six** payload members.
The existing opaque role/anchor/AGBACK1 coverage and fixed frontend material/config/
AGPAIR placement are reused. Bundled mode initializes its own empty consumed/lock
namespace and160-byte AEGFRN1 C data, with the same protected modes. It also places its own8192-byte
`var/db/aegvium/frontend/security.records` root:wheel0600, using the same bounded
empty-segment format anchored to the selected first generation predecessor.
External mode creates no frontend records, and the six-member inspector payload
is unchanged. These initial
bytes grant no fresh custody, runtime admission or replacement authority.

Every created file uses exclusive/no-follow writes, bounded metadata/hash readback,
file sync and parent-directory sync. Any fault retains partial state and prevents
successful handoff; no partial target or historical data is deleted. After all
owned local file/directory closure, success emits only:

```text
AGCOMMISSION1 <32-hex-generation> <64-hex-full-descriptor-sha256> <64-hex-package.images-sha256>
```

It means observed placement, **not Ready**, service enablement, physical process
retirement, target freshness, credential validity or authority to start. The caller
still owns the original commissioning/tool process and exclusive target lifetime.

## Remaining integration and evidence

Aegvium owns its production8.0 profile, package/commission composition and setup
instructions. Bootweave is an external general-purpose installer: only reusable
schemas/extension mechanisms belong there, never Aegvium-specific dispatch,
accounts or roles. The actual generic installation job still must supply the
original target lifetime; a profile cannot issue that authority. No new concrete
profile syntax is invented before the generic schema is provided. The private
`tools/commission-owner.py` / `install.site`7.9 workflow remains historical research;
none of its ISO pins, arbitrary root-hook delivery or execution authority is
promoted to production by this ABI. No new generic installer schema is defined.

Still missing are actual native package artifacts/recursive signatures and closure,
the real installer-owned fresh-target invocation/handoff, native service ordering/enable/readback,
complete required frontend audit/health, same-appliance principal/network/key/backend
isolation, strict original-wire and inspection/backend fidelity, aggregate resource
limits, crash/recovery and mandatory four-second shutdown acceptance. The source
recipe/commission body closes an internally owned implementation gap; it provides
none of that native qualification and does not activate a service.


## Regular package service controls

The packaged `/etc/rc.d/aegvium`0555 and `/usr/local/libexec/aegvium/service`0555
connect fixed start/status/stop source paths in the existing owners. Commissioning
persists the explicit nonsecret profile as `/etc/aegvium/frontend-mode`,
root:wheel0600, exactly `bundled`+LF or `external`+LF. Absence is a refusal, never
an implicit external mode. The six-member initial payload archive is unchanged.

The client accepts `mode`, `stop-all` or `<inspector|frontend> <status|stop>`. It reads
only the fixed profile, or opens one transient root-only Unix connection to the
selected owner. Its immutable native gate is false before all file/socket effects.
Each owner opens its own protected fixed endpoint and validates same-connection
root credentials; the fixed protocol has no arbitrary path, PID, signal or command.
See [control lifetime/accounting](../../docs/milestones/M2/LOCAL-STATUS.md#root-only-owner-control-source).

`status` reports the actual owner's phase with `qualified=0`; it is not serving
readiness. `stop` exits2 after a valid retiring reply because cancellation is pending.
The rc stop path bypasses running-state prechecks, requests both owners even
after partial startup, and returns failure/pending rather than
claiming reclamation. `reload` and external-profile restart refuse; bundled restart is guarded source only. A subsequent rc process has
no original-child wait custody: endpoint absence, a STOP reply and parsed C cannot
issue qualified restart. The guarded successor source consumes the existing qualified protected-history
provenance under both original namespace locks; no replacement PID/receipt
authority is added. Actual native provenance and timing proof remain missing.

The rc start callback reads the commissioned mode and polls each owner up to
12 times. It checks the inspector again after the bundled frontend starts.
OpenBSD 8.0's rc.subr startup timer signals direct children of the rc shell
with ALRM when the timer exits. A foreground subshell runs the startup checks
and returns their status before the timer is retired. This keeps both owners
out of the rc shell's remaining child list. Each owner still waits for its
own original child. Startup never adopts a PID or signals a partial launch.

A successful start return alone cannot establish continued operation. Check
both owner statuses again after rc exits, then exercise timed restart and
shutdown. The four-second shutdown budget includes notification time for both
owners. Only the offline fixture admits manual activation.


The same existing frontend-owner executable also has the exact
`prepare-successor` source command for a stopped bundled generation-only successor.
See [the fixed source transaction](../../docs/milestones/M2/NORMAL-CLEAN-SETTLEMENT.md#normal-generation-only-successor-preparation-source).
It derives g+1 and the matching full-digest backend binding in memory from the
actual protected current files under both existing exclusive locks; no manually
staged successor files are needed. It never resets U/C, changes
roles/keys/endpoints or grants Ready. Source gating remains false; no new package
binary, service actor or rc restart proof is added. Actual generation preparation,
crash/durability and successor admission remain native qualification work.


Bundled rc restart source now invokes fixed `service stop-all`, then
`frontend-owner prepare-successor-before <T0>`, then existing rc start. The start step reads the
commissioned mode again and refuses a change away from bundled mode before
starting either owner. The scalar supplies timing data only. The normal successor acquires
both trusted clean histories before the conservative common shutdown cutoff,
then performs separately bounded configuration preparation. It never infers
physical cleanup from a stop reply, absent socket or parsed C alone. See
[shared stop source and native gaps](../../docs/milestones/M2/NORMAL-CLEAN-SETTLEMENT.md#shared-stop-and-rc-restart-source).
Service control, inspector launch and frontend launch retain their qualification gates.
