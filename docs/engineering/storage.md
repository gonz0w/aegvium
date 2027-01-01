# Generated-output storage

This local rule adopts the optional read-only guard from Agent Temper revision
`1c9e9fb7e5e1152691dbc669d5f7222a7c0c377d`, outside the immutable method bundle.
Source, required small reproducers and compact text results are retained. Copies
of full test datasets, build archives and VM disks are not normal evidence.
Existing retained/native holds and cleanup approvals remain controlling.

## Allocation gates

`make storage-preflight` checks the actual `.tools` destination, including a cache
symlink target. Ordinary output has a 20 GB allocated budget, 2 GB expected peak
and a host free-space reserve after that peak of the smaller of 200 GB or 10%
of filesystem capacity. `make storage-image-preflight` requires explicit reviewed
`IMAGE_OUTPUT_BUDGET_BYTES` and `IMAGE_PEAK_BYTES`; it grants no VM authority.
These are decimal-byte local defaults, not universal Temper policy. A larger run
needs a reviewed explicit local budget before generation, not a retry override.
External run roots must be added with repeated `--output` to the Python command;
separate filesystems need separate checks. Account for concurrent peak demand.
A snapshot reserves no space; recheck before later substantial allocation stages.

The existing build/tool entry points listed by Makefile now call these gates.
Direct tool-bootstrap scripts also invoke the gate. Other direct scripts and
held native executors are not silently rewritten or activated.
The preflight never deletes old data to make a run fit. Unavailable measurements
or exceeded limits stop dependent generation. Keep one verified canonical OS
input per identity and protect all bases referenced by surviving overlays.

## Source and retention

`make storage-git-check` checks staged blobs and the current committed tree. It
rejects generated disk/media extensions and blobs above 10 MiB. Genuine source
asset exceptions need exact reviewed paths; ignore patterns alone are insufficient.
The normal source check entry invokes this guard. It does not inspect or rewrite
old Git history, and cannot prevent bytes already downloaded during checkout.

Every new run must own its temporary location, remove only its explicitly disposable
outputs after success/failure/interruption, and leave a small text receipt with
source/input identity, result, allocated output and free-space measurements.
Failed-run inputs needed for unresolved diagnosis remain held with an owner and
cleanup trigger. Never purge a whole cache, follow symlinks for deletion, delete
by age, remove active work or infer that an ignored file is disposable.
Existing VM cleanup paths and authority are unchanged; automatic cleanup of old
VMs is not implemented or authorized by this adoption. No native execution or
product acceptance follows from these portable source checks.

## Host test logs

Make wraps the Python tools suite, Go contract tests, race and fuzz profiles,
and the two host research test commands. Keep existing contract-check steps,
test counts, limits, native experiments and research inputs intact.
Direct tool invocations outside Make are outside this coverage. Keep native
and existing evidence under their own policies. The reviewed source of
[retention.py](../../tools/retention.py) is Temper revision
`d1386e39e68af5f192d9fe94371d391e45648ef2` under its
[BSD license](../../.agent-temper/LICENSE). The [local adapter](../../tools/run_retained.py)
uses the existing storage guard and [limits](../../retention.toml).

For each suite, host OS and architecture, retain the last two completed
passes or failures in the user's private `$HOME/.temper-test-logs-v1` project
store across checkouts. Use a persistent home outside Git. Each store retains
a compact `cycles.json` ledger. It holds failures and interruptions.
An interruption does not advance the window. Only newly managed, verified,
unheld expired logs may retire automatically after a fresh matching preview.
Record the retired IDs and storage measurements printed to stderr.

Before the first two-cycle run on a bound three-cycle store, coordinate
all checkouts and stop new admissions for that suite. Confirm holds first.
With owner approval and an idle group, run
`python3 -B tools/run_retained.py --migrate SUITE` with the exact Make suite
name under its normal account on the original host OS and architecture.
Keep the receipt. This verifies limits, log contents, group and ledger
under lock, updates the window and retires only expired unheld logs
against a matching plan. A repeat rechecks the current state.
Stop on refusal, partial removal or an unexpected writer. Preserve the
ledger and all holds. Never edit the ledger or switch homes to avoid
a refusal. Keep the compatible runner when rolling back other changes.
Retired log detail cannot be restored from a digest.

Use only approved diagnostics. Do not share raw logs. Keep commands and exact
source changes with the review evidence. HEAD identifies the checkout base.
For unversioned copies the ledger identifies the adapter only. Use the helper's
`set_hold` function with a cycle ID and reason before further runs if a
successful log needs protection. Only the authorized owner may release a hold.
On unexpected output, budget refusal, lock contention or interrupted storage,
stop and preserve evidence for review. Never edit the ledger to resume.

The project log budget is 512 MiB with a 64 MiB capture limit per run and
1 GiB free-space reserve. The existing allocation gates also apply. Account
for concurrent peaks separately. A capture overflow keeps forwarding output,
marks the retained prefix and blocks acceptance. A check error preserves
the failed status. A runner error otherwise returns 125. Run the existing
supervisor over the whole foreground process group. No new native, cleanup
or publication authority applies outside these logs.
