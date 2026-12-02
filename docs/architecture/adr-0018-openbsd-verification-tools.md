# ADR 0018 — Offline OpenBSD 8.0 verification tools

Status: scoped development tooling for #128, #28 and draft #126.

Use the existing tool versions on a disposable OpenBSD 8.0 arm64 guest.
The official OpenBSD package repository supplies Python 3.14.7, PyYAML
6.0.3, Git and ShellCheck 0.11.0. The OpenBSD package key and native
`pkg_add` authenticate the offline package closure. The repository records
the exact archive hashes and the expected installed ShellCheck hash.
Go 1.27.2 is the official OpenBSD arm64 release archive, pinned by its
published SHA-256. Gitleaks 8.30.1 is built natively from its exact Go module
archive against the source's checked-in `go.sum` using a read-only module
mirror. This profile keeps the guest offline during tooling setup and tests.

ShellCheck uses GPL-3.0, Gitleaks MIT, Go BSD-3-Clause, Python the PSF
license, PyYAML MIT and Git GPL-2.0. These are development tools and retain
their upstream notices. No tool binary is shipped in the appliance or
committed to this repository. The profile adds no runtime dependency.

Verify archive identity against the pins before installing the package
closure with the release's package signature validation. On the guest,
install the signed local packages with `PKG_PATH` pointing to the staged
`packages` directory. As an ordinary user in a fresh checkout, run
`python3.14 tools/bootstrap-openbsd-verification.py /path/to/inputs`.
Inputs include the two pinned archives, the package closure and
`go-proxy`, a file mirror populated from the candidate and the pinned
Gitleaks module using Go checksum verification. Then run the tagged #28
tests and `make verify`. Keep output and VM custody separate from
appliance installation, commissioning and runtime qualification.
