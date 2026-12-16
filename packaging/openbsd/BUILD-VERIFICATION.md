# OpenBSD payload comparison, 2026-12-13

Two independent builds of the regular `aegvium-0.0.0.tgz` package produced
**identical staged payloads**. The compressed unsigned packages had different
hashes. This is the native comparison for [#32](https://github.com/gonz0w/aegvium/issues/32)
in [#137](https://github.com/gonz0w/aegvium/pull/137).

## Inputs and procedure

| Input | Value |
| --- | --- |
| Signed commit | `d63211783cc25dd2ece4f30fa0d6fbcf75d8af30` |
| Tree | `3f92e00d77f87425b63a7e3df0e3da6133b8a86e` |
| Main base | `b0224e9c395fb14f553a1d8af769c8b0cb3fbcc5` |
| Git source archive SHA-256 | `8c76570a970a3925f9323e14d7632425e3dd9f0ca50dd071f8c0ef5243b69abe` |
| Build environment | OpenBSD 8.0 amd64 under QEMU, Go 1.27.5, HAProxy 3.2.25, base libc 104.0 and libpthread 28.1 |

Each offline guest started from a separate empty writable overlay on the same
read-only builder base. Each used its own nonroot source directory, empty Go
build cache and empty module cache. Each fetched modules from local archives
only. Both ran `go mod download`, `go mod verify` and `make source-package`
in the [regular package recipe](README.md#regular-package-recipe). The
`go.mod` and `go.sum` hashes matched the checkout before and after both builds.

B completed its own archive before importing A's staging tree with permissions
preserved. The [comparison command](README.md#compare-staged-payloads) ran on
OpenBSD and returned 0. An independent host calculation confirmed the same
digest. A separate archive readback matched all 46 members to each build's
stage and checked the recorded hashes, sizes, root and wheel ownership, modes,
rc script, architecture and declared dependencies.

## Observations

| SHA-256 | Value |
| --- | --- |
| Staged payload, A and B | `79f102e24cbd619cf1a1252e64ccc71adc2aea92c8dbd69937451e91841e4eef` |
| Unsigned archive A | `9075ab5837d934965265b25e968560ef614208e898091adf8ce80ce64e321f65` |
| Unsigned archive B | `cf34e2515113a9338e9015d5a7063630cace96f4c9571b466f0ec4dcf04f255b` |

The decompressed archives differed only in 46 `@ts` values and the time and
checksum fields of the `+CONTENTS` and `+DESC` tar headers. The diagnostic
comparison accounted for those fields in memory. Both original archives were
preserved. Use the actual archive hash for each artifact. The staged digest
cannot identify an archive for signing or installation.

## Earlier failures and limits

- An initial preflight rejected 33 pre-extracted module directories. AppleDouble
  files were present. Neither successful build reused those directories.
- A's initial transfer stopped at a partial disk block after packaging. Padding
  the transfer and verifying the original byte count and SHA-256 recovered
  the unchanged output. B used a padded transfer from the start.
- Native `pkg_info -f` refused A's unsigned archive. Signature enforcement
  stayed enabled. Both builders shut down, the backing image hash matched,
  and the disposable overlays and transfer devices were removed.

This run did not sign or install the regular package. The earlier
[installed lifecycle](https://github.com/gonz0w/aegvium/pull/126#issuecomment-7679056885)
used the distinct disposable package. Release provenance, signing, installed
acceptance and service qualification remain separate.

## Follow-up on the regular package

After the build comparison, [lab signing and installed file verification](https://github.com/gonz0w/aegvium/pull/137#issuecomment-7681201994)
and [offline commissioning and cold boot](https://github.com/gonz0w/aegvium/pull/137#issuecomment-7681530974)
passed. The service stayed disabled. The regular package and the earlier
disposable lifecycle build have different activation policies.

The [archive checks](README.md#check-each-regular-archive) were replayed on
the host against the two retained native outputs above. Both reproduced
the staged digest and all 46 members. The lab signing output for A had
SHA-256 `2eeb9db81b0e29d8c28b15e562cd6713cbf8278b577a8a2df5efc3d584d4786b`.
Its original compressed bytes matched A and failed comparison with B.

An initial attempt to read the signing output directly with Go's gzip reader
failed on the long header comment. The paired comparison checks that the
comment and flag are the only additions. Native signature verification
remains a separate requirement. No signing key was used for this replay.

## OpenBSD guest replay of the archive checker

[PR #138](https://github.com/gonz0w/aegvium/pull/138) merged as
`6801109ca26413d627748dcf1926edbb35b3b9fe`, tree
`be0d26aefd9493717b80ac7bb6fc053b32f333cd`. The checker was cross-built
from that tree with Go 1.27.5 for OpenBSD amd64 using `CGO_ENABLED=0`,
`-trimpath` and `-buildvcs=false`. Its SHA-256 was
`4ebad5169764c16bfdd8773f44fdd051deb3de969eff8327191b0f157155d157`.

On 2026-12-13 a disposable OpenBSD 8.0 amd64 builder ran the checker on
read-only inputs without networking. The first harness waited for an
interactive boot prompt on an automatically booting image and timed out
before mounting the filesystems writable. After checking the overlay,
the corrected run waited for the builder shell.

- `comparepayload -archive` matched all 46 files for each archived build above.
  A matched its lab signing output. B paired with that output was rejected.
- Native `signify -Vz`, `pkg_info -f` and `pkg_add -I` succeeded. All 46
  installed paths, sizes, hashes, owners, groups and modes matched.
- Without commissioning, `service mode` exited 77. Both `rcctl start aegvium`
  and `rcctl restart aegvium` exited 1. The service remained disabled and
  no service processes or runtime directory appeared.
- `pkg_delete -I` removed all 46 paths and restored the package inventory.
  Shutdown, QCOW2 consistency and read-only backing hash checks passed.
  The overlay, generated ISO and redundant inputs were removed.
  Private receipt SHA-256
  `97f6410b28ced9a4362edd1d4b386327c9ba1ad7aa5b1c72bafaa10d0f171769`.

This checks the previous lab package. The updated Vectivium grant changes
the next payload and requires fresh builds. Successful service activation,
enforcement and production signing remain outside this result.
