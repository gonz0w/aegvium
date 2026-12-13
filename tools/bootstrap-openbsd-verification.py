#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Prepare offline verification tools as an ordinary user in OpenBSD 8.0."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads((ROOT / 'tools/openbsd-verification-pins.json').read_text())


def check(path, expected):
    with path.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
            raise SystemExit(f'Verification input hash mismatch: {path.name}')


def main(inputs):
    if (platform.system(), platform.release(), platform.machine()) != ('OpenBSD', PINS['release'], PINS['architecture']):
        raise SystemExit('This offline verification profile requires OpenBSD 8.0 arm64')
    if os.geteuid() == 0:
        raise SystemExit('Run as an ordinary user after signed packages are installed')
    if platform.python_version() != (ROOT / '.python-version').read_text().strip():
        raise SystemExit('Python does not match the repository pin')
    subprocess.run([sys.executable, '-c', 'import yaml; assert yaml.__version__ == "6.0.3"'], check=True)
    subprocess.run([sys.executable, str(ROOT / 'tools/storage_preflight.py')], check=True)
    installed_shellcheck = Path('/usr/local/bin/shellcheck')
    check(installed_shellcheck, PINS['shellcheck_executable_sha256'])
    for name, checksum in PINS['packages_sha256'].items():
        check(inputs / 'packages' / name, checksum)
    for key in ('go', 'gitleaks'):
        pin = PINS[key]
        check(inputs / pin['archive'], pin['sha256'])

    tools = ROOT / '.tools'
    paths = [tools / name for name in ('go', 'bin', 'venv', 'gitleaks-source')]
    if any(path.exists() or path.is_symlink() for path in paths):
        raise SystemExit('Use a fresh worktree without existing verification tools')
    (tools / 'bin').mkdir(parents=True)
    python = tools / 'venv/bin/python3'
    python.parent.mkdir(parents=True)
    python.symlink_to(Path(sys.executable).resolve())
    (tools / 'bin/shellcheck').symlink_to(installed_shellcheck)
    with tarfile.open(inputs / PINS['go']['archive']) as archive:
        archive.extractall(tools, filter='data')
    pin = PINS['gitleaks']
    source = tools / 'gitleaks-source'
    with zipfile.ZipFile(inputs / pin['archive']) as archive:
        archive.extractall(source)
    env = {**os.environ, 'GOENV': 'off', 'GOWORK': 'off', 'GOTOOLCHAIN': 'local',
           'GOPROXY': (inputs / 'go-proxy').as_uri(), 'GOSUMDB': 'off', 'GOVCS': 'off',
           'GOFLAGS': '', 'CGO_ENABLED': '0', 'GOMAXPROCS': '2',
           'GOCACHE': str(tools / 'contract-go-cache'), 'GOMODCACHE': str(tools / 'contract-mod-cache')}
    go = str(tools / 'go/bin/go')
    subprocess.run([go, 'build', '-mod=readonly', '-trimpath', '-buildvcs=false',
                    '-ldflags=-X=github.com/zricethezav/gitleaks/v8/version.Version=8.30.1',
                    '-o', str(tools / 'bin/gitleaks'), '.'],
                   cwd=source / (pin['module'] + '@' + pin['version']), env=env, check=True)
    subprocess.run([go, 'mod', 'download'], cwd=ROOT, env=env, check=True)
    subprocess.run([str(tools / 'bin/gitleaks'), 'version'], check=True)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: bootstrap-openbsd-verification.py INPUTS_DIRECTORY')
    main(Path(sys.argv[1]).resolve(strict=True))
