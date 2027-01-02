# Matched stock comparison for #15

## Scope and design

MR-01 (M1-03, WAF-04/06). Compare the #164 TLS-at-relayd companion
and configured Caddy on one approved disposable OpenBSD 7.9 amd64 guest.
Extend only the stock configured profile. Keep the existing controls,
signed verification, unchanged pins, offline build, two CPUs, 2 GiB RAM,
no egress, 65 GB combined and 10 GB incremental storage, 3,600 seconds total,
3,000 seconds build, one attempt and no retry. No product activation.

MR-02. Use the same guest-built Go driver as UID 32767. Run configured
Caddy in its own child first and the cross-built CLI behind stock relayd
second. Use the same logical requests over verified loopback HTTP/1.1 TLS
with fresh connections, SNI app.test, initial app.test and api.test routes,
and the same backend code. Keep driver and backends outside the measured
process set. Measure serial GET and JSON POST after warmup. Reject an
invalid reload, verify old service, dispatch replacement while a backend
request is held, release it, verify new and removed routes, roll back,
stop and restore the plain backend. Count effects independently of responses.
The hold proves overlap with dispatch, not the internal activation instant.

MR-03. Capture phase-boundary [OpenBSD ps](https://man.openbsd.org/OpenBSD-7.9/ps.1)
CPU time and summed RSS for the stable serving processes including relayd
workers. Exclude transient readiness probes. Record request durations,
reload acknowledgement times, connection counts, backend effects and owned
configuration storage. Report observed samples only. Shared pages can be
counted repeatedly, process CPU is quantized, and order, different builds,
TLS stacks, emulation and host contention preclude a speed or capacity ranking.

## Test design and rollback

MR-04. Fail closed on missing/duplicate or reordered phases, wrong effects,
invalid metrics or provenance, stale routes, unverified recovery, control
failures or incomplete cleanup. Exercise parser mutations, profile selection,
host Caddy integration and existing regression gates. Require source, image,
process, listener, TLS asset and guest teardown receipts. Retain partial results
on failure. Revert the opt-in profile and test harness together to return to
#164. TCP passthrough, identity, the separate wire study, sustained performance,
hard resource limits and adoption remain outside this run.

## Admission matrix

| Phase | Required response sequence | Backend effects |
| --- | --- | --- |
| Warm | 200 | 1 |
| Steady | Eight GET/JSON POST pairs, all 200 | 16 |
| Rejected reload | 200 on the original API | 1 |
| Replacement | 200 held, 200 added, 421 removed | 2 |
| Rollback | 200 restored, 421 removed | 1 |
| Outage | 502 | 0 |
| Recovery | 200 | 1 |

Each measured request uses one new connection. An unmeasured 421 readiness
probe may poll before warmup and must leave no backend effects. Require exact
backend method, authority, path, transport and body. Record latency through
response EOF and separate dispatch-to-acknowledgement times in microseconds.
Report the steady CPU delta relative to warmup and sampled RSS in KiB.
Configuration size is the active serialized JSON length only. Exclude the
relayd profile, certificates, logs, cache and driver from that size. Neither
arm measures peak temporary storage or complete appliance cost.

## MR-05. Serving process diagnostics for #15

The first #169 companion run passed warm and steady samples with six
processes, then failed membership equality at rejected reload. The previous
trace has no identifiers or changed sample. A fork before checker exec could
appear as an extra relayd descendant. Worker turnover and incomplete process
observations remain possible. None is established by a count alone.

Keep the same ps fields, descendant selection, sampling times and exact sorted
PID comparison. A change, including replacement at equal count, is terminal.
Only after failure, compare one more bounded observation for diagnosis.
Report arm, phase, counts before and after, additions, removals, direct relay
children added, whether removed IDs disappeared, changed command or left
the tree, and how many additions still appear as relayd, a checker
or another command, or no longer appear. An unavailable observation cannot
clear failure. No PID, process listing or command line leaves the guest.

Exercise additions, removals, equal-size replacement, changed command,
unavailable follow-up and unchanged membership. Reject diagnostic records
in successful traces. Keep the failed log hash and exit status in the run
report. No retry, worker exclusions or changes to the protocol gates.

## MR-06. Distinguish checker creation from worker turnover for #15

The two successful stock runs (#166 and #167) observed six serving processes
at all seven companion boundaries. The third #169 attempt saw a seventh
direct relayd child at replacement. On the single follow-up the same PID
was running the readiness checker. The stock script launcher forks before
executing the checker. MR-06 refines MR-05 classification for this profile
only. All prior failed samples remain failed.

Require one Caddy process or six companion-side serving processes. Compare
sorted PID, parent and command against the warm baseline at every boundary.
If the original companion sample contains seven candidates, allow one
bounded follow-up using the same ps fields. Require exactly one direct
relayd leaf to change to the configured checker, with the same PID and
parent, and the other six identities intact in both samples. Apply the
same rule at warmup before freezing the baseline. Missing processes,
unobserved exec, changed parents, multiple extras, other commands,
replacement at equal count or unavailable confirmation fail the gate.

Use only the original CPU and RSS samples for the six serving processes.
Report the observed count and confirmed transition separately. Keep raw
identifiers inside the guest. No repeated sampling until success. Check
both positive and ambiguous traces, metric selection and host receipt
mutations. Preserve all other MR and PC gates and the single-attempt limits.
Rollback restores the MR-05 sampler and matching receipt validation.
