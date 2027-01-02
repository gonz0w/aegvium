# Bounded admission, native in-flight lifecycle and CLI source build

Status: bounded owned-lab implementation/qualification under existing #15 and native-build evidence under #14. Appliance budgets, trust and adoption remain separate gates.

LC-01 (PRD, WAF-04/06): cap application work at four admitted requests across all route generations, before body/WAF/proxy work. Reject excess application requests explicitly with generic 503 and zero backend effects; health stays independent. Preserve prior route/TLS/reload behavior. This laboratory ceiling is an experimental policy, not a production capacity/latency/memory budget.

LC-02 (EDD): add a nonblocking four-slot admission owner outside the generation lease, shared across reloads. Release a slot on every handler return, including denied/error requests. Keep the existing eight data connections/two prefix workers, request/response bounds and timeouts. Saturation indicates temporary admission failure, not disabled enforcement or assurance that client retries are safe. Build engine, ready checker and actual CLI offline on OpenBSD with the pinned compiler/export, as UID 32767; bind all outputs to build/install/ordinary/connected receipts and never substitute a host binary in native CLI mode. Existing source-build mode without CLI remains compatible. No new dependency.

LC-03 (Test Design): host four held handlers/excess 503/no-effect/released-slot recovery, distinct health, old generation drain and shared capacity across replacement. Native actual CLI through relayd: four simultaneous admitted/held requests across two configured routes, fifth request 503/no effect, healthy independent health, exact body/authority/header effects and restoration; concurrent mixed benign/SQL burst; a live old-generation response while SIGHUP replaces the map, then removed/new authorities and rollback. Assert response/effects separately, observe backend high-water count <=4, no hostile forwarding, bounded completion and cleanup. Preserve prior 38 path and 163 ordinary semantics; keep new load/lifecycle rows separately admitted. Native build requires exact compiler/source manifest, nonroot UID and engine/checker/CLI output hashes matching installed/actually executed outputs. Retain all failures and correct/rerun within this batch.

LC-04 (compatibility/rollback): disposable lab/.test/loopback only, no service enable/live network/BootWeave schema. Do not infer hard process memory/CPU/storage limits, throughput, zero downtime, safe retry or full adversarial load acceptance from a small burst. Source compilation does not authenticate original installed image/relayd lineage. Roll back the admission gate while preserving test/native build receipts; restore the prior cross-build path by omitting the explicit combined native CLI build flag. Frontend authority/local sender containment, Caddy parity, authenticated rule updates and appliance adoption remain open.

## Native result

[Curated receipts](../../../research/native/lab-concurrency-observations.json) bind runtime `b1c7a92b3bb5143459f338bde02d541576f34abb`, tree `18be02385e4b94d6633da1cdb19629c9e4fbe0f6` and run `4917839c-7aaa-4f98-a869-3afbb6ce245a`, with 88 runtime fingerprints. Offline OpenBSD compilation built the engine fixture, ready checker and actual companion as UID 32767. All three build hashes match installed/actually executed outputs; CLI SHA-256 `1132dca64cc31c4a6ff72f6b2abed4514202ee358cfd7efa171a03108b07bc72`. The 784-file source/vendor manifest is retained in ignored raw evidence with its canonical hash/count published, without the full upstream inventory. Compiler archive/executable/source identities are distinct from original installed-image/daemon lineage.

All 163 ordinary, 42 serialized path and three separate load/lifecycle phases passed. The prior 38 path semantic rows, body/CRS/51-file inputs and historical evidence stayed unchanged. Four held requests across HTTP/HTTPS targets completed 200; the fifth returned generic 503 with no extra backend effect, while independent health returned 200. A mixed burst returned two 200/two 403 with exactly two 22-byte benign bodies. A held old-generation verified HTTPS response completed 200 during SIGHUP replacement; no accepted acknowledgement was observed before its 500ms release. The new map admitted alt.test and removed api.test; exact original-map restoration recovered api.test and removed alt.test. Backend high-water/active-after counts were 4/0, 2/0 and 1/0. All effects matched source/authority/body/clean metadata.

The new seven workload effects plus two new serialized allow controls and prior nineteen effects totaled twenty-eight. Client outcomes and backend effects remain separate; excess/hostile requests had none in this matrix. Health observations are sampled and the in-flight study is one bounded scenario. This does not establish hard process resources, performance budgets, general cancellation/zero-downtime/retry safety or soak acceptance.

Host real-WAF workload tests, Go/vet/race/cross, offline export and 63 local checks passed. The initial Python fake-builder fixture used macOS's aliased /var temporary path and was rejected by existing strict file checks; only fixture resolution changed. Original failure log hash is retained. The single signed native source-build/run passed with authenticated 34 patches/zero pending/reboot, bootstrap rejection, source/base invariance and process/backend/listener/foreground relayd/socket/TLS-assets/VM cleanup, without escalation. No native failure or expectation weakening. Advisory scan still reports zero affected imported packages/reachable symbols plus five module-only x/net HTTP/2 findings; pins unchanged and selected-graph review/refresh remains #13 work.

LC-01–04 bounded implementation/qualification is complete pending review. Original installed image/relayd attribution, sender containment/frontend authority, Caddy parity, authenticated rules updates and hard resource/performance/security/appliance acceptance remain gates. No service enable, live network, product or BootWeave schema change.

## Stock companion comparison (#15)

SL-01. Revisit the earlier serialized reload failure on the accepted
OpenBSD 7.9 amd64 baseline with the existing [transport diagnostics](REQUEST-WIRE.md#ordinary-transport-diagnostic-follow-up).
Use only `--official-baseline --source-build --lab-proxy` via
`make research-native-official-lab`. Reject injection, other studies
and missing native output. Keep the separate stock engine profile intact.

SL-02. Apply the [stock engine build gates](NATIVE-ENGINE.md#stock-engine-and-readiness-checker-build-14)
to the same source export plus the existing CLI build step. Require 1,792 MiB
available on separate /home and 192 MiB serving /var. Reserve 1,200 seconds
for compilation plus 420 seconds for installation, two 180-second repeats
and verification. Keep the 2,400-second total, two CPUs, 2 GiB RAM,
restricted loopback and no guest egress. Match all three UID 32767 outputs
to their root-owned 0555 installations, actual run receipts and post-run
hashes. Host binaries cannot substitute for guest output.

SL-03. Reject mixed modes, insufficient space or time, missing CLI, changed
execution identity and incomplete composition in host tests. Run local
verification, focused transport helper race tests, vet and cross-builds.
One approved stock snapshot after signed verification, 65 GB combined and
10 GB additional peak, no retry. Require 163 ordinary cases, 42 serialized
paths, three load phases and seven startup rejects. Keep exact responses,
backend effects, call counts, timeouts and cleanup. Preserve redacted
partial results separately on failure. A repeat cannot establish the cause
of the earlier failure. No later wire study, runtime adoption or service
activation. Rollback removes the stock companion selector and keeps evidence.

### Stock companion result

[PR #163](https://github.com/gonz0w/aegvium/pull/163) records signed
`0230f0d63150422d09ff7549204cc0ca9d92ce77`, tree
`b3e12025ca7bbd25b82909768c4bb272f74d36b5`, and stock OpenBSD 7.9 amd64
run `0b331951-0330-48b8-819c-8dbcad662599`. Report SHA-256
`58aef40f1b5ceaccd0819da417e03764f98f63c020c80d257470409e47b0f849`.

All 163 engine cases, 42 companion paths, three load phases and seven
startup rejections passed using guest-built outputs. All 53 transport
records reconciled, including the four expected negative outcomes.
The three previously failing reload cases met their response and backend
effect expectations. Source, base, application, listener, TLS and VM
teardown checks passed. The [original failure](../../../research/native/request-wire-native-failure.json)
remains unexplained. This run did not include the later 52-row wire study.

## Passive companion EOF diagnostics for #15

SL-04. Run 4f8365df on the second #169 candidate recorded four round-trip
EOFs without a response or backend effect. The calls began 1,912–2,306 ms
after the trace origin and ended by 2,385 ms. The reload observer had not
started. The request trace alone cannot identify the closing endpoint.

Extend the test client's existing per-call record with elapsed milliseconds
from request start to the first successful TCP connect, TLS start, successful
TLS completion, connection acquisition, successful request write and first
response byte. Record -1 for a milestone unobserved at completion. Freeze
the snapshot when the call finishes. Concurrent callbacks may arrive late,
and response reading may overlap writing. A local write does not establish
upstream receipt. Never retain addresses, certificate data, request bytes,
raw errors or a process inventory.

SL-05. Keep the same HTTP client, timeouts, call sequence, health observer,
failure classification and all response, effect and teardown gates. No extra
probe, retry or parser study. Check callback ordering where guaranteed,
bounds, redaction, late callbacks and incomplete failure receipts. Reject
missing or inconsistent milestone fields on new runs. Keep the original
receipts under their original schema. Rollback removes the test hooks and
corresponding receipt fields and tests together. No application binary source
or runtime policy changes.

## Before the in-flight reload

SL-06. On c1b2e226 the last load call completed TLS at 422 ms and wrote
at 423 ms. EOF followed at 435 ms without a response byte. The coordinator
timed out waiting for backend entry before sending SIGHUP. The client
trace cannot distinguish a missing upstream connection from a backend
handshake or handler interruption. The reload under test had not begun.

Observe only the existing API fixture during the single in-flight call
after mixed work completes. Count new connections, certificate selection
callbacks, handler starts and appended API receipts. Snapshot at the entry
or timeout decision before signaling or releasing. Record the expected
next transport ID, elapsed milliseconds, entry outcome and whether the
client result was already queued. Ignore late callbacks. Counts cover
the window, without attributing a particular socket or an EOF to a process.

SL-07. Preserve the one-second entry wait, held work, signal ordering,
response, health, effect, cleanup and subsequent gates. No added traffic,
retries, runtime changes or raw event data. Require one coherent entry
record matching the last successful load call for admission. Preserve
partial observations separately on failure. Check timeout, late events,
redaction, malformed records and success correlation. Roll back the test
hooks, host checks and new receipt together. Earlier receipts stay unchanged.

SL-08. On a6493355 the cleartext recovery fixture rebuilt the API server
without its connection callback. The TLS and handler callbacks survived.
The guest returned 200 on call 47, but the host rejected zero connections
with one certificate callback, handler and receipt. Keep that failed result.
Construct both servers with the same observer. Run the host TLS workload
on the replacement and assert all four counts before dispatch. The fix
requires fresh native evidence. It cannot explain the earlier EOF.
