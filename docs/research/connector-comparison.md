# Existing connector comparison

The stock comparison below updates the original 2026-10-14 source and API review. Historical observations retain their original scope. [Scoped assessment](../milestones/M1/CONNECTOR-ASSESSMENT.md), [source fingerprints/anchors](../../research/coraza/connector-source-comparison.json) and [proposed ADR](../architecture/adr-0001-ingress-inspection.md).

The reviewed coraza-caddy v2.6.2 tag resolves to the existing pinned commit `82b47274c867754b5c91285b2671dfb2f6e2690f`. Ten selected blobs match their Git object identities; LICENSE/go.mod SHA-256 values match the earlier dependency review. This is GitHub source provenance, not signed-release or installed-binary attribution. That original source-only assessment added no dependency or execution. The subsequent [isolated execution module](../../research/connector/README.md), [dependency review](dependency-review.md) and [ADR-0002](../architecture/adr-0002-isolated-connector-comparison.md) now add private fixture execution, while leaving the companion graph unchanged.

## Stock OpenBSD 7.9 recommendation

For [M1 issue #15](https://github.com/gonz0w/aegvium/issues/15), keep strict
Caddy as the single-process reference. Retain relayd TCP passthrough for
comparison only where independent dispatch to healthy inspectors justifies
a second service. The ordinary loopback runs do not demonstrate that benefit.
With passthrough the companion holds the TLS key and checks SNI against HTTP
authority. Terminating TLS at relayd keeps the key outside the companion but
loses the original SNI in PROXY v1. **Neither arrangement demonstrates both
frontend key custody and mandatory inspection** as required by the separate
[M2 decision](../architecture/adr-0010-frontend-key-mandatory-inspector.md).
No runtime selection follows.

| Decision | Strict Caddy with coraza-caddy | Stock relayd with Go companion |
| --- | --- | --- |
| Who checks authority? | In [#164](https://github.com/gonz0w/aegvium/pull/164), strict mode returned 421 with no backend call for mismatched hosts. Permissive mode forwarded. Caddy accepted the tested alternative Host port. | The TLS-at-relayd control forwarded the mismatch. The [earlier passthrough study](#companion-tls-ownership-comparison) rejected it and the wrong port. TCP avoids a second HTTP parser. Earlier HTTP pipeline failures and half-close variance still stand. |
| Who owns identity and privilege? | The configured child combines TLS, inspection and proxying under an unprivileged account. The direct peer needs no local proxy assertion. A single process holds both key and backend access. | Passthrough requires a trusted sender for PROXY metadata. The privileged guest setup owns PF and relayd lifecycle. The unprivileged companion depends on that ordering and needs key access. Sender filtering alone leaves backend isolation separate. |
| Who handles failures? | The connector maps the tested reader errors to 500 in the API harness. The integration must invalidate pooled rules when file content changes under an unchanged configuration string. | Raw middleware returned 200 without forwarding on the same errors. The companion has to enforce explicit errors, bounded replay, body lifetime, cancellation and cleanup. Route replacement also needs coordination with relayd health and shutdown. |
| What does denial prevent? | The API request denials prevented backend calls. Configured response denials returned 406 after one backend call each. | The engine API showed the same distinction. A blocked response cannot undo application work. Do not retry a request on that basis or infer full response coverage from these examples. |

### Recovery and cost with TLS at relayd

The [matched run](https://github.com/gonz0w/aegvium/pull/166) used fresh
connections. In each arm 25 measured connections produced 22 backend effects.
Invalid configuration left service intact. A held request completed across
replacement dispatch, removed routes returned 421, and rollback restored the
original route. An outage returned 502 without an effect and the first request
after restoration returned 200. Dispatch overlap does not establish atomic
activation or explain the [earlier reload failure](https://github.com/gonz0w/aegvium/issues/105).

| One sequential run | Caddy | relayd terminating TLS + companion |
| --- | ---: | ---: |
| Median of 16 steady requests (ms) | 27.413 | 79.965 |
| Serving CPU delta from warm to steady (ms) | 290 | 1,200 |
| Highest sampled summed RSS (KiB) | 68,932 | 77,620 |
| Replacement acknowledgement (ms) | 16.586 | 205.265 |
| Active JSON (bytes) | 2,685 | 226 |

Caddy ran first under QEMU TCG with two CPUs and 2 GiB RAM. The guest built
the connector and the host cross-built the companion. CPU time is quantized,
RSS can count shared pages repeatedly, and JSON excludes relayd configuration,
trust material, logs and temporary storage. These [samples](../milestones/M1/MATCHED-RESOURCES.md)
cannot rank capacity or predict resource use with TLS moved into the companion.

### Protocol limits with TLS in the companion

In [#167](https://github.com/gonz0w/aegvium/pull/167), each arm returned five
verified HTTP/1.1 successes with exact bytes and one backend effect apiece,
including fixed and chunked JSON. Caddy reused the connection four times after the
initial acquisition. The companion closed after every response. No forwarded
identity headers reached the backend. All eight guest PF views matched after
restoration. Shared loopback addresses cannot distinguish the address used
inside inspection from the socket peer.

Both clients received the entire finite response. Neither acknowledged the
prefix within [250 ms](../milestones/M1/PROTOCOL-COMPARISON.md). This cannot
locate the delay or predict sustained streaming. Upgrades can leave HTTP
inspection after hijack. Keep upgraded frames, indefinite streams, HTTP/2 and
HTTP/3 outside the demonstrated profile.

### Maintenance and decision limits

Caddy reduces custom transaction and proxy code but adds framework updates,
module licensing and pool invalidation to release review. The #167 offline
build checked 155 target modules and 205 notice files. Its four loaded graph
scans reported zero advisory IDs after the [reviewed refresh](../architecture/adr-0003-research-advisory-refresh.md).
Earlier findings below belong to earlier graphs. A smaller companion module
graph still leaves Aegvium responsible for coordinating two services, policy
restoration, key rotation, route rollback and bounded shutdown.

Keep #15 open for the remaining parser and identity evidence. The 52-row
wire comparison remains unexecuted. Track parser work under #16, CRS coverage
under #17, adoption under #18 and product identity under #21. The linked PRs
retain distinct source, commands, failures, skips and teardown records.
Revising this recommendation changes no installed service or evidence.

## Behavioral and maintenance boundary

| Concern | Pinned existing connector source | Measured Aegvium position / custom ownership |
|---|---|---|
| Request errors | `ServeHTTP` returns a structured Caddy 500 error when request processing reports an error. | Raw engine middleware previously produced implicit-200/no-backend reader-error outcomes; the research gate explicitly returns 500. The identical-input native API fixture confirms raw middleware 200/no effect versus the connector adapter 500/no effect for short fixed/malformed chunk bodies; the companion pre-read guard remains a separate explicit-error layer. |
| Body replay | Request processing feeds inspected bytes and the remaining original body through a combined reader, preserving the original closer. | Aegvium's test gate admits a bounded replay and counts original Close/errors; the 128-byte cap is a fixture choice. Neither source pattern proves general wire/concurrency safety. |
| HTTP metadata | Adds promoted Host and normalized TransferEncoding values to Coraza; server name derives from Host. | Go normalization and relayd's extra HTTP parser are measured; this cannot recover rejected or normalized raw headers. Host-derived server name is not verified TLS SNI. |
| Client identity | Uses Caddy's client-IP context value when available, otherwise RemoteAddr. | Trusted-prefix parsing and readiness are separate fixtures; sender containment and TLS/authority metadata are still unqualified. Connector code alone does not authenticate proxy headers. |
| Transaction lifecycle | Defers logging/Close, records Close errors, and uses a Caddy usage pool to share WAF instances across compatible reloads. | Fresh WAFs per research case do not qualify production reload, concurrent drain or memory reuse. Custom integration must explicitly own these behaviors. The source pool key hashes configured directive/include strings and the CRS flag; this is not a rule-file-content hash. The native API study now confirms content-blind reuse during overlapping identical-string provisioning; a changed directive string loads changed bytes and explicit rollback works. Full server/rule-distribution lifecycle remains unqualified. |
| Response phases | Interceptor processes response headers/body, buffers where configured, and maps response processing errors/interruptions. | Both native API arms deny two synthetic phase-3/4 responses with 406 and no leaked response token, after one inspected backend effect each. Full CRS response/streaming parity and appliance policy remain unqualified. |
| Flush and upgrades | Conditional flushing; successful hijack skips subsequent HTTP response processing. | This source path does not establish WAF inspection of upgraded frames. Upgrade/streaming rejection or support requires explicit native policy/tests. |
| Framework boundary | Example executable imports Caddy's standard modules and connector; module declares 181 requirements (7 direct, 174 indirect). | Two direct engine/bundle dependencies in Aegvium's research module do not establish a smaller runtime footprint. The Caddy declaration includes test/build modules; The separate target fixture graph loads 152 third-party modules (153 on the host), with exact legal fingerprints and advisory review. These are loaded inputs, not linked-symbol/resource/performance evidence. |

Immutable source anchors: [request/transaction handling](https://github.com/corazawaf/coraza-caddy/blob/82b47274c867754b5c91285b2671dfb2f6e2690f/coraza.go#L197), [request replay/metadata](https://github.com/corazawaf/coraza-caddy/blob/82b47274c867754b5c91285b2671dfb2f6e2690f/http.go#L17), [response interception](https://github.com/corazawaf/coraza-caddy/blob/82b47274c867754b5c91285b2671dfb2f6e2690f/interceptor.go#L253), [identity helper](https://github.com/corazawaf/coraza-caddy/blob/82b47274c867754b5c91285b2671dfb2f6e2690f/utils.go#L54), [module declarations](https://github.com/corazawaf/coraza-caddy/blob/82b47274c867754b5c91285b2671dfb2f6e2690f/go.mod). Exact reviewed anchors are also machine-readable in the fingerprint manifest.

## Executed API comparison

[Native receipts](../../research/native/connector-comparison-observations.json) retain 98 runtime fingerprints for signed candidate `67642aa40944da6a020de8c5f213531d726d0430`, exact cross-built output hash, unprivileged execution and independent server/listener/VM cleanup. Forty close-only HTTP/1.1 rows run identical inputs through public engine middleware and the actual Caddy registered connector, with an owned standard-library proxy/backend. Twenty-two additional observations compare fresh WAF construction and connector pool reuse across changed file bytes, explicit configuration changes, rejection and rollback. All 163 ordinary engine cases remain passing; prior body/CRS semantic rows and companion module hashes are unchanged.

Both arms preserve exact permitted bytes/authority and deny request attacks without backend effects. The connector reports explicit 500 on reader errors where raw middleware returns implicit 200 with no effect. Two synthetic response denials return 406 after one backend effect each; they do not undo application work or qualify the full CRS response corpus. Both accept Go-normalized CL+TE and preserve the spoofed forwarding header deliberately carried by the fixture proxy. Neither observation is an authenticated identity or safe framing policy. Admitted replayed POSTs reach one versus three original source Close calls; arbitrary-reader idempotence is unqualified.

The actual connector context/provision/request preparation/cleanup APIs execute, but the surrounding error renderer and proxy are fixture code. This first run is not a configured Caddy server, relayd-connected Caddy topology, TLS comparison or native Caddy compilation. The subsequent [offline native fixture build](../../research/native/connector-native-build-observations.json) repeats the identical API matrix with its exact native output; full-server scope remains separate. Its cross-built 71 MiB test binary is not an appliance-footprint measurement. Earlier relayd HTTP pipeline failures and half-close variance remain unchanged in their original reports.

The [loaded advisory record](../../research/connector/advisory-review.json) reports nine advisory IDs/eight imported-package IDs/seven symbol-level IDs for host and target static scans. The first test-only scan omitted dependency imports and is explicitly unadmitted. These original graph results stay historical. [Compatible remediation and fresh native repeats](../../research/native/dependency-remediation-observations.json) now remove all seven symbol-level IDs; two module-level/one package-level IDs remain. Direct engine/rules/framework pins stay fixed; CEL compatibility and deprecated unimported OpenPGP remain adoption blockers. The legal/NOTICE/MPL review authorizes private unmodified execution, with distribution obligations still separate.

## Comparative work still required under #15

See the [stock assessment](#stock-openbsd-79-recommendation) for subsequent recovery, resource and protocol results. Wider parser, sender, streaming and response coverage remains open. The following component studies describe their own candidates.

## Actual configured server comparison

The [configured-server receipts](../../research/native/configured-caddy-observations.json) extend the API result with actual Caddy TLS/HTTP routing/WAF/reverse-proxy/Load/Stop. Thirty native cases and five configuration observations cover verified frontend/backend TLS, exact effects, metadata removal, body/attack/response phases, invalid replacement/activation/removal/rollback and teardown. The fixture explicitly disables admin, persistence, automatic HTTPS and non-HTTP/1.1 protocols in a child with owned XDG paths; it does not qualify stock defaults.

The same logical app.test-SNI/api.test-Host request forwards under permissive Caddy and the existing relayd companion, but returns 421 with zero effects after Caddy strict_sni_host is enabled. Matched SNI succeeds. The TLS-at-relayd baseline has no SNI in stock PROXY v1 and cannot establish that binding; the alternative below changes TLS ownership. Caddy accepts a tested wrong Host port rejected by the companion; text-media rejection is 403 versus 415. These concrete differences require an explicit supported authority/media policy. Response denials still follow an application effect; no rollback/retry guarantee. Resource/streaming/soak, full CRS, local-sender containment, residual advisories and adoption remain open.

## Companion TLS ownership comparison

The [passthrough study](../../research/native/tls-passthrough-observations.json) now supplies a tested companion alternative to the permissive TLS-at-relayd baseline: stock TCP relayd forwards into mandatory PROXY then companion TLS. Matched app/api and the owned ingress port pass; app-SNI/api-Host and its inverse return 421 with zero effects. Empty/unknown/removed SNI fails handshake. The fixed authority rule rejects wrong port, uppercase and trailing dot. Caddy strict results remain from their earlier source-bound run; the two profiles are not declared fully equivalent.

All new code uses Go standard library and existing Coraza inputs; no graph versions or third-party legal obligations change. Local sender authentication remains unresolved: a forged prefix reaches inspected service. TLS key/certificate operations move into the companion, which needs a reviewed production privilege and rotation policy. Protocol/streaming, full CRS/application tuning, hard resources/soak, residual connector advisories and lineage/distribution gates remain open.

## Conditional local sender boundary

The [owned PF study](../../research/native/sender-containment-observations.json) addresses the tested direct-local-sender gap for fresh IPv4 data sockets when active loopback filtering permits only relayd's socket UID. Forty-four cases compare open/protected/rollback/reprotected phases with exact effects, active policy hashes and native allow/block counters. Invalid replacement preserves known good and selected static PF views restore. The original uncontained 29-case result remains unchanged.

No companion non-test Go or dependency change is needed for this boundary. It does not implement trusted address propagation into Coraza, backend isolation, cryptographic authentication, existing-session revocation or a production privilege policy. Other lab traffic remains reachable. Caddy's configured comparison is not rerun or declared equivalent; certificate/resource/protocol/adoption gates remain open.

## Explicit client identity and body lifetime

The [new companion study](../../research/native/client-identity-observations.json) adds opt-in validated PROXY source address/port into Coraza Request.RemoteAddr, leaving transport identity unchanged by default. Ten direct TLS component rows use actual test-only identity rules; six context/five body-lifetime/six response-boundary tests and two CLI check-only checks are separate from the actual CLI's normal-CRS 44-case/four-PF-phase matrix. The caller must maintain sender containment; the process does not authenticate PROXY or verify PF, and open forged-prefix controls remain admitted.

The experiment also found an adapter body-lifetime race despite passing source-advisory scans. A bounded post-inspection copy now prevents backend writer access to transaction-owned bytes after cleanup; original failure, twenty focused race repetitions and fresh native outcomes remain distinct. The first native attempt also returned empty 200 for a stalled HTTPS backend; explicit context/deadline checks after response EOF and six deterministic response-boundary cases now enforce the unchanged two-second/502 contract. The [failed attempt](../../research/native/client-identity-native-failure.json) remains separate. No dependency versions change. Caddy is not rerun or declared equivalent; its previous findings and residual advisory gates remain source-bound. Product policy, backend isolation, audit/certificates, full protocols/resources and adoption remain open.

## Local backend boundary

The [separate backend study](../../research/native/backend-isolation-observations.json) addresses the earlier sender-only templates' open backend ports for fresh sockets from a different local UID. Eight direct attack attempts and eight independent effects across four phases distinguish successful open/rollback bypass from protected immediate rejection, with verified HTTPS and healthy inspected CLI controls. Native program hashes match the prior identity candidate because no non-test Go or dependency inputs changed. Three independent PF restorations and all previous semantic controls pass. This does not establish remote backend isolation, production accounts/startup ordering, protection against root/allowed-UID compromise or full connector/resource parity; Caddy is not rerun or adopted.
