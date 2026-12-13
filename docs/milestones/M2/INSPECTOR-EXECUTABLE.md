# Inert inspector and sole-supervisor source path

Status: source implementation only. Default inspector and supervisor entries
return77. The explicit source supervisor also refuses before signal setup, storage or launch through an immutable false gate. No source entry, credential reader, engine constructor, actual fork,
pledge, signal or native operation was executed in this slice. The
[current validation policy](../../engineering/review.md#security-validation-output-and-access)
applies. The four-second shutdown target still requires native evidence.

## Concrete executable composition

`cmd/aegvium-inspector` reaches the real startup only on OpenBSD with all three
tags `aegvium_transport_source,aegvium_engine_source,no_fs_access`. It consumes
the actual inherited FD3 AGBOOT descriptor, loads fixed protected role-local
materials, constructs the existing explicit-root TLS receiver, requires every
route to select the actual pinned engine policy, constructs that engine and
binds its single generation. Both CONTROL and DATA listeners must bind before
AGSTART112 can let the supervisor report an owned inspector to rc.d. A partial
bind or failed handoff closes the acquired listeners once. The inspector writes
AGSTART112 and transfers access to
the same retained control file to the existing Stop/retirement handler. There
is no second FD owner, FileConn, duplicate, reopen or public material provider.
The parent retains responsibility for partial startup and physical cleanup.

Retirement stops admission before it finishes writing the acknowledgement. The
DATA loop can therefore finish first while idle or waiting for capacity. In
that case the inspector still requires a successful retirement result. The
listener joins and job drain share one three-second deadline from the first
loop completion. An early CONTROL exit, failed acknowledgement or expired
deadline fails shutdown. Only the original supervisor can observe child exit.
These rules do not establish the whole-appliance four-second timing target.

Role files are fixed below `/etc/aegvium/inspector`: `cert.pem`, `key.pem`,
`server.der`, and `client-<configured lowercase SHA256>.der` for every configured
frontend anchor. Ancestors are nonsymlink root:wheel directories without special
or group/other-write bits. Files are root:dedicated-inspector-GID0440, regular,
nlink1; no ambient roots or public-endpoint key is used. Existing bounds are
65536 certificate bytes,16384 private-key bytes,16384 bytes per DER anchor and
at most eight client anchors. Cap+1 reads, independent readback, current named/
opened identity checks and once-only Close precede actual credential parsing.
Read buffers and uncertain handles stay process-owned. Account/material
installation now has an unexecuted fixed fresh-builder source connection; no real
account or role file was inspected, created or changed. See
[fixed commissioning](FIXED-COMMISSION-OWNER.md) for its private-media obligations.

AGSTART112 is eight ASCII bytes `AGSTART1` followed by existing AGCHECK104.
For the retained public fixture its SHA256 is
`1512f8456b86df34f0780bb7b399d60440b308b2263507c64c970481cf8acbcb`.
It reports local prepared configuration/policy, never serving readiness, an
allow verdict, frontend acceptance or supervisor identity.

`cmd/aegvium-supervisor/main.c`, built explicitly with
`AEG_INSPECTOR_SOURCE`, is one fixed single-threaded source caller. It commits
durable U through existing storage/pair code before forking. The adapter checks
root real/effective/saved IDs, resolves only the dedicated `_aegvium` account,
sets SIGCHLD to default with no auto-reaping and retains only the actual positive
fork receipt as its signal/wait target. Parent duplicate closure still runs if
clock observation fails. Child preparation reuses existing FD3/closefrom/triple-ID
reduction and fixed pathname exec with an empty environment; failure exits77.
Only that private channel's exact cached tuple can match AGSTART. No supplied
PID, FD, receipt, callback or historical process can enter this constructor.

Stop/tick use existing controller deadlines and fixed Stop/ACK frames. Reads and
waitpid are nonblocking; no journal I/O enters active stop/escalation/wait.
SIGKILL is attempted once only while the captured child remains exclusively
wait-owned. Terminal wait or lost wait identity permanently prevents later
signaling. Sent/missing/denied signals and ACK retain the envelope; actual known
terminal plus one successful local parent-end Close precede logical reclamation.
Fork failure has an actual owned-pair cleanup path. Close uncertainty never
authorizes retry. The [normal-clean source](NORMAL-CLEAN-SETTLEMENT.md) now settles U→same-gC only after this actual surviving supervisor’s terminal and complete local-close path. It does not repair supervisor loss or prepare a replacement.

## Qualification and remaining product connections

The [approved DATA source](DATA-REQUEST-SOURCE.md) now derives the exec-surviving
`stdio rpath inet prot_exec` candidate from fixed numeric listeners/backend TLS,
file/loader reads, memory/timer/thread/FD use and executable mapping. This adds
only the required network source promise; it excludes dns, proc, exec, id and
descriptor passing after exec. The immutable network-qualification gate remains
false before credential/engine/listener initialization. No pledge call ran. Actual
Go/loader/Coraza/X509 syscall compatibility, exec survival and no-descendant/
no-export behavior must qualify before any operational entry is admitted.

The DATA source now owns one same-connection request, one fixed backend attempt,
and transaction/lease lifetime through terminal cleanup. It has no operational
Ready or launch authority. Supervisor build/placement and dedicated account/role
installation are source only. Matching descriptor bytes and a retained target
FD cannot stand in for actual frontend ownership/acceptance. BootWeave is unchanged.

The [private backend loader](PRIVATE-BACKENDS.md) now joins fixed startup and
fresh-builder placement. It prepares exact route/role/root-bound TLS state only;
it grants no independent backend attempt. [AGPAIR2](AGPAIR2.md) explicitly binds
CONTROL/DATA; the closed network source never infers another endpoint. All
installed custody, listener privileges, confinement and native resource/4s gates
remain unqualified, including the changed exec-surviving promise set.

Native acceptance still needs exact installed S/I/loader/compiler/cache lineage,
fresh-image and matching pair custody, protected material read/failure controls,
SIGCHLD/exclusive wait/PID reuse controls, stuck startup/control/engine faults,
stop/ACK/escalation/terminal/descriptor cleanup, resources and the entire original
four-second target. Host pure/intercepted tests and OpenBSD compile-only output
provide none of these runtime receipts. No new user trust decision is adopted.
