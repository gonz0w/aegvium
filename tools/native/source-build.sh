#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Controller-owned disposable guest only.
set -eu
export GOTELEMETRY=off GOTOOLCHAIN=local GOENV=off GOWORK=off
[ "$(uname -srm)" = 'OpenBSD 7.9 amd64' ]
[ "$(id -u)" = 0 ]
export AEGVIUM_BUILD_PROGRAM=BUILD_LAB_PROGRAM
cd BUILD_DIRECTORY
[ "$(sha256 -q go.tar.gz)" = 'COMPILER_SHA256' ]
[ "$(sha256 -q source.tar.gz)" = 'SOURCE_SHA256' ]
tar -xzf go.tar.gz
tar -xzf source.tar.gz
chown -R root:wheel go src
chmod -R a+rX go src
[ "$(sha256 -q go/bin/go)" = 'EXECUTABLE_SHA256' ]
mkdir output
chown nobody output
chmod 700 output
[ "$(go/bin/go env GOVERSION)" = 'go1.27.5' ]
[ "$(go/bin/go env GOOS)" = 'openbsd' ]
[ "$(go/bin/go env GOARCH)" = 'amd64' ]
printf 'BUILD\tcompiler\t%s\n' "$(sha256 -q go/bin/go)"
printf 'BUILD\tsource\t%s\n' "$(sha256 -q source.tar.gz)"
# Shell expansion and build identity checks run as the unprivileged user.
# shellcheck disable=SC2016
su -m nobody -c 'set -eu; umask 077; [ "$(id -u)" -ne 0 ]; cd BUILD_DIRECTORY/src; export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOMAXPROCS=2 GOOS=openbsd GOARCH=amd64 GOAMD64=v1; export GOFLAGS=""; export GOCACHE=BUILD_DIRECTORY/output/cache GOPATH=BUILD_DIRECTORY/output/gopath TMPDIR=BUILD_DIRECTORY/output; printf "BUILD\tuid\t%s\n" "$(id -u)"; BUILD_DIRECTORY/go/bin/go test -mod=vendor -p=2 -c -o BUILD_DIRECTORY/output/engine.test; BUILD_DIRECTORY/go/bin/go build -mod=vendor -p=2 -o BUILD_DIRECTORY/output/readycheck ./cmd/readycheck; if [ "$AEGVIUM_BUILD_PROGRAM" = 1 ]; then BUILD_DIRECTORY/go/bin/go build -mod=vendor -p=2 -o BUILD_DIRECTORY/output/labproxy ./cmd/labproxy; fi'
[ "$(sha256 -q go/bin/go)" = 'EXECUTABLE_SHA256' ]
[ "$(sha256 -q source.tar.gz)" = 'SOURCE_SHA256' ]
printf 'BUILD\tbinary\t%s\n' "$(sha256 -q output/engine.test)"
printf 'BUILD\tchecker\t%s\n' "$(sha256 -q output/readycheck)"

if [ "$AEGVIUM_BUILD_PROGRAM" = 1 ]; then printf 'BUILD\tprogram\t%s\n' "$(sha256 -q output/labproxy)"; fi
