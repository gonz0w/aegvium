# SPDX-License-Identifier: BSD-3-Clause
"""Bounded Aegvium engine repeat. Generic QEMU/SSH setup adapted from Nomvium."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import resource
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

PROGRESS = load('native-progress')
CLEANUP = load('native-cleanup')
LIFECYCLE = load('lifecycle-components')
IMAGE = load('native-image')
BASELINES = load('native-baseline')
PATCHES = load('openbsd-patches')
BUILD = load('native-build')
SIGNALS = load('relayd-signals')
WIRING = load('relayd-wiring')
BODY = load('relayd-body')
LAB_PROXY = load('lab-proxy')
LAB_TLS = load('lab-tls')
SENDER = load('sender-containment')
CLIENT_IDENTITY = load('client-identity')
BACKEND_ISOLATION = load('backend-isolation')
REQUEST_WIRE = load('request-wire')
CONNECTOR = load('connector-comparison')
CONFIGURED = load('configured-caddy')
MATCHED = load('matched-resources')
PROTOCOL = load('protocol-comparison')
PINS = json.loads((ROOT / 'research/native/image-pin.json').read_text())

SSH_HARDEN = b'''set -eu
umask 077
cat > /etc/ssh/sshd_config.aegvium-lab <<'EOF'
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AuthenticationMethods publickey
AuthorizedKeysFile .ssh/authorized_keys
AuthorizedKeysCommand none
AllowUsers root
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
EOF
sshd -t -f /etc/ssh/sshd_config.aegvium-lab
cp /etc/ssh/sshd_config.aegvium-lab /etc/ssh/sshd_config
rcctl reload sshd
rm -f /root/.ssh/id_rsa /root/.ssh/id_rsa.pub
'''


def qemu_command(image, port, work):
    return [shutil.which('qemu-system-x86_64') or 'qemu-system-x86_64',
            '-machine', 'pc,accel=tcg,hpet=off,smm=off', '-cpu', 'max',
            '-smp', '2', '-m', '2048', '-snapshot', '-display', 'none',
            '-monitor', 'none', '-serial', f'file:{work / "serial.log"}',
            '-rtc', 'base=utc,clock=host', '-netdev',
            'user,id=net0,net=192.168.122.0/24,host=192.168.122.1,'
            'dns=192.168.122.3,dhcpstart=192.168.122.254,ipv6=off,restrict=on,'
            f'hostfwd=tcp:127.0.0.1:{port}-192.168.122.254:22',
            '-device', 'virtio-net-pci,netdev=net0',
            '-device', 'virtio-balloon-pci', '-object', 'rng-builtin,id=rng0',
            '-device', 'virtio-rng-pci,rng=rng0',
            '-drive', f'file={image},format=qcow2,if=virtio']



def ssh_config(path, port, key, work):
    path.write_text(f'''Host fixture
    HostName 127.0.0.1
    User root
    Port {port}
    IdentityFile "{key}"
    IdentitiesOnly yes
    IdentityAgent none
    StrictHostKeyChecking accept-new
    UserKnownHostsFile "{work / 'known_hosts'}"
    BatchMode yes
    ConnectTimeout 5
    LogLevel ERROR
''')
    path.chmod(0o600)



def verify_rejection(response):
    if response.returncode != 255 or b'Permission denied (publickey)' not in response.stderr:
        raise RuntimeError('public bootstrap rejection not proven')


EXPECTED = {
    'TestPinnedCRSSmoke/' + name for name in
    ('benign-query', 'benign-post', 'sql-injection', 'script-injection')
} | {'TestRequestInterruption/' + name for name in
     ('benign-get', 'uri-denied', 'benign-post', 'body-denied', 'body-limit',
      'detection-uri', 'detection-body')} | {'TestInvalidRulesRejected', 'TestBodyReadFailure'} | {
    'TestExplicitInspectionError/' + name for name in
    ('empty-benign', 'benign-post', 'read-error', 'partial-read-error',
     'uri-denied', 'body-denied', 'detection-uri')}
EXPECTED |= {'TestProxyV1Accepted/' + name for name in ('coalesced', 'one-byte', 'two-requests', 'maximum')} | {
    'TestProxyV1Rejected/' + name for name in ('missing', 'truncated', 'overlong', 'bare-lf', 'magic', 'family',
    'unknown', 'v2', 'source', 'destination', 'leading-zero-address', 'mapped-ipv6', 'zero-port', 'overflow-port',
    'leading-zero-port', 'signed-port', 'duplicate-space', 'tab', 'extra-field', 'wrong-destination')} | {'TestProxyV1ReadFailure'}
EXPECTED |= {'TestProxyV1Conn/' + name for name in ('coalesced', 'deadline-cleared', 'timeout-silent', 'timeout-partial',
    'malformed', 'initial-deadline-failure', 'clear-deadline-failure', 'invalid-budget')} | {
    'TestProxyV1TCP/' + name for name in ('handoff', 'timeout')}
EXPECTED |= {'TestProxyV1Listener/' + name for name in ('progress', 'capacity', 'close-pending',
    'close-undelivered', 'engine-gate', 'accept-failure')} | {
    'TestProxyV1ListenerTCP/' + name for name in ('progress', 'bare-head')}
EXPECTED |= {'TestProxyReady/' + name for name in ('transitions', 'head', 'route', 'method', 'nil', 'close', 'accept-failure', 'server-bounds')} | {
    'TestProxyReadyTCP/' + name for name in ('lifecycle', 'accept-failure')}
EXPECTED |= {'TestReadyProbe/' + name for name in ('ready', 'unavailable', 'redirect', 'malformed', 'oversized', 'body', 'missing-no-store', 'keepalive', 'validation', 'dial-failure', 'silent-timeout')} | {
    'TestReadyCheckerTCP/' + name for name in ('transitions', 'refused', 'silent', 'malformed', 'invalid-argument', 'missing-executable')}
GROUPS = {'TestPinnedCRSSmoke', 'TestRequestInterruption', 'TestExplicitInspectionError', 'TestProxyV1Accepted', 'TestProxyV1Rejected', 'TestProxyV1Conn', 'TestProxyV1TCP', 'TestProxyV1Listener', 'TestProxyV1ListenerTCP', 'TestProxyReady', 'TestProxyReadyTCP', 'TestReadyProbe', 'TestReadyCheckerTCP'}


CORPUS_KEYS = {(mode, role, kind) for mode in ('On', 'DetectionOnly')
               for role in ('query', 'form', 'json', 'cookie') for kind in ('benign', 'sql', 'script')}
EXPECTED |= {'TestPinnedCRSRequestCorpus/' + mode + '/' + role + '-' + kind for mode, role, kind in CORPUS_KEYS}
GROUPS |= {'TestPinnedCRSRequestCorpus', 'TestPinnedCRSRequestCorpus/On', 'TestPinnedCRSRequestCorpus/DetectionOnly'}


def parse_crs_corpus(text):
    observations = {}
    pins = re.findall(r'^\s*crs_corpus_test.go:[0-9]+: CRS-INPUTS ([0-9a-f]{64})$', text, re.MULTILINE)
    wanted_pin = hashlib.sha256((ROOT / 'research/coraza/crs-inputs.json').read_bytes()).hexdigest()
    if pins != [wanted_pin]:
        raise ValueError('missing/duplicate/mismatched pinned CRS inputs')
    for line in text.splitlines():
        if 'CRS-CORPUS ' not in line:
            continue
        match = re.fullmatch(r'\s*crs_corpus_test.go:[0-9]+: CRS-CORPUS (\{.*\})', line)
        if not match:
            raise ValueError('malformed CRS observation line')
        item = json.loads(match[1])
        if set(item) != {'mode', 'role', 'kind', 'status', 'backend', 'rules', 'phases'}:
            raise ValueError('unknown/missing CRS observation field')
        key = (item['mode'], item['role'], item['kind'])
        if key not in CORPUS_KEYS or key in observations:
            raise ValueError('unknown/duplicate CRS vector')
        attack = item['kind'] != 'benign'
        denied = attack and item['mode'] == 'On'
        if (type(item['status']) is not int or type(item['backend']) is not int
                or item['status'] != (403 if denied else 200) or item['backend'] != (0 if denied else 1)):
            raise ValueError('CRS enforcement/backend mismatch')
        rules, phases = item['rules'], item['phases']
        if (not isinstance(rules, list) or not isinstance(phases, list) or len(rules) != len(phases)
                or any(type(i) is not int or not 100000 <= i <= 999999 for i in rules)
                or rules != sorted(set(rules))
                or any(type(p) is not int or not 1 <= p <= 5 for p in phases)):
            raise ValueError('invalid CRS rule/phase receipt')
        family = 942 if item['kind'] == 'sql' else 941
        if attack and not any(i // 1000 == family for i in rules):
            raise ValueError('attack lacks expected CRS family match')
        observations[key] = item
    if set(observations) != CORPUS_KEYS:
        raise ValueError('missing CRS corpus vector')
    return [observations[k] for k in sorted(observations)]


BODY_CASES = {
    'form-benign': ((200, 1), (200, 1)), 'json-benign': ((200, 1), (200, 1)),
    'form-sql': ((403, 0), (403, 0)), 'json-script': ((403, 0), (403, 0)),
    'exact-cap': ((200, 1), (200, 1)), 'declared-over': ((200, 1), (413, 0)),
    'unknown-over': ((200, 1), (413, 0)), 'understated-over': ((200, 1), (413, 0)),
    'invalid-json': ((400, 0), (400, 0)), 'text-media': ((403, 0), (415, 0)),
    'encoded-json': ((403, 0), (415, 0)), 'read-error': ((200, 0), (500, 0)),
    'partial-read-error': ((200, 0), (500, 0)),
}
BODY_KEYS = {(profile, name) for profile in ('baseline', 'gated') for name in BODY_CASES}
EXPECTED |= {'TestBoundedBodyAdmission/' + profile + '/' + name for profile, name in BODY_KEYS}
EXPECTED |= {'TestBodyAdmissionHeaders/' + name for name in ('utf8-json', 'identity-json', 'duplicate-media',
              'malformed-media', 'unsupported-charset', 'duplicate-encoding', 'short-declared', 'long-declared')}
GROUPS |= {'TestBoundedBodyAdmission', 'TestBoundedBodyAdmission/baseline', 'TestBoundedBodyAdmission/gated', 'TestBodyAdmissionHeaders'}


def parse_body_admission(text):
    items = {}
    for line in text.splitlines():
        if 'BODY-ADMISSION ' not in line:
            continue
        match = re.fullmatch(r'\s*body_admission_test.go:[0-9]+: BODY-ADMISSION (\{.*\})', line)
        if not match:
            raise ValueError('malformed body admission line')
        item = json.loads(match[1])
        if set(item) != {'profile', 'case', 'status', 'backend', 'read', 'closed', 'rules', 'phases'}:
            raise ValueError('unknown/missing body admission field')
        key = (item['profile'], item['case'])
        if key not in BODY_KEYS or key in items:
            raise ValueError('unknown/duplicate body admission case')
        gated = item['profile'] == 'gated'
        status, backend = BODY_CASES[item['case']][int(gated)]
        if (any(type(item[n]) is not int for n in ('status', 'backend', 'read', 'closed'))
                or item['status'] != status or item['backend'] != backend or not 0 <= item['read'] <= 4096
                or item['closed'] != int(gated) or gated and item['read'] > 129):
            raise ValueError('body status/backend/read/ownership mismatch')
        rules, phases = item['rules'], item['phases']
        if (not isinstance(rules, list) or not isinstance(phases, list) or len(rules) != len(phases)
                or any(type(i) is not int or not 100000 <= i <= 999999 for i in rules)
                or rules != sorted(set(rules)) or any(type(p) is not int or not 1 <= p <= 5 for p in phases)):
            raise ValueError('invalid body matched-rule receipt')
        if item['case'] in ('form-sql', 'json-script'):
            family = 942 if item['case'] == 'form-sql' else 941
            if not any(i // 1000 == family for i in rules):
                raise ValueError('body attack lacks expected family')
        if item['case'] == 'invalid-json' and 200002 not in rules:
            raise ValueError('malformed JSON lacks processor rejection evidence')
        if gated and item['case'] in ('declared-over', 'text-media', 'encoded-json', 'read-error') and item['read'] != 0:
            raise ValueError('early body rejection consumed bytes')
        if gated and item['case'] in ('unknown-over', 'understated-over') and item['read'] != 129:
            raise ValueError('actual-byte limit witness missing')
        if item['case'] == 'partial-read-error' and item['read'] != 16:
            raise ValueError('partial reader failure witness missing')
        if gated and status in (413, 415, 500) and rules:
            raise ValueError('gate rejection reached inspection')
        items[key] = item
    if set(items) != BODY_KEYS:
        raise ValueError('missing body admission case')
    return [items[key] for key in sorted(items)]


HTTP_BODY_CASES = {
    'fixed-json': (200, 1, 1, 22, 22, 'none'), 'json-script': (403, 1, 0, 39, 39, 'none'),
    'form-sql': (403, 1, 0, 22, 22, 'none'), 'fixed-over': (413, 1, 0, 129, 0, 'none'),
    'chunked-json': (200, 1, 1, -1, 22, 'none'), 'chunked-over': (413, 1, 0, -1, 129, 'none'),
    'short-fixed': (500, 1, 0, 23, 22, 'none'), 'bad-chunk': (500, 1, 0, -1, 0, 'other'),
    'invalid-json': (400, 1, 0, 11, 11, 'none'), 'text-media': (415, 1, 0, 8, 0, 'none'),
    'conflicting-cl': (400, 0, 0, None, 0, 'none'), 'identical-cl': (200, 1, 1, 22, 22, 'none'),
    'cl-te': (200, 1, 1, -1, 22, 'none'), 'unsupported-te': (501, 0, 0, None, 0, 'none'),
    'stalled-chunked': (413, 1, 0, -1, 129, 'timeout'),
}
EXPECTED |= {'TestBodyAdmissionTCP/' + name for name in HTTP_BODY_CASES}
GROUPS |= {'TestBodyAdmissionTCP'}


def parse_http_body(text):
    observations = {}
    keys = {'case', 'status', 'handler', 'backend', 'content_length', 'transfer_encoding', 'header_lengths',
            'source_read', 'source_closed', 'source_close_error', 'wire_read', 'request_bytes', 'request_sha256',
            'body_sha256', 'rules', 'phases', 'connection_closed', 'server_joined', 'listener_absent'}
    benign_hash = hashlib.sha256(b'{"payload":"ordinary"}').hexdigest()
    for line in text.splitlines():
        if 'BODY-HTTP ' not in line:
            continue
        match = re.fullmatch(r'\s*body_http_test.go:[0-9]+: BODY-HTTP (\{.*\})', line)
        if not match:
            raise ValueError('malformed HTTP body receipt')
        item = json.loads(match[1]); name = item.get('case')
        if set(item) != keys or name not in HTTP_BODY_CASES or name in observations:
            raise ValueError('unknown/duplicate/missing HTTP body fields/case')
        status, handler, backend, length, read, close_error = HTTP_BODY_CASES[name]
        if (any(type(item[k]) is not int for k in ('status', 'handler', 'backend', 'source_read', 'source_closed', 'wire_read', 'request_bytes'))
                or (item['status'], item['handler'], item['backend'], item['source_read'], item['source_closed'], item['source_close_error']) != (status, handler, backend, read, handler, close_error)
                or item['content_length'] != length or length is not None and type(item['content_length']) is not int
                or not 0 < item['wire_read'] <= item['request_bytes'] <= 4096
                or not re.fullmatch('[0-9a-f]{64}', item['request_sha256'])
                or item['body_sha256'] != (benign_hash if backend else '')
                or any(item[k] is not True for k in ('connection_closed', 'server_joined', 'listener_absent'))):
            raise ValueError('HTTP body status/normalization/byte/close/cleanup mismatch')
        te = (['chunked'] if length == -1 else []) if handler else None
        headers = ([] if length == -1 else [str(length)]) if handler else None
        if item['transfer_encoding'] != te or item['header_lengths'] != headers:
            raise ValueError('HTTP parser header normalization mismatch')
        rules, phases = item['rules'], item['phases']
        if (not isinstance(rules, list) or not isinstance(phases, list) or len(rules) != len(phases)
                or any(type(i) is not int or not 100000 <= i <= 999999 for i in rules)
                or rules != sorted(set(rules)) or any(type(p) is not int or not 1 <= p <= 5 for p in phases)):
            raise ValueError('invalid HTTP body rule/phase receipt')
        if name in ('json-script', 'form-sql'):
            family = 941 if name == 'json-script' else 942
            if not any(i // 1000 == family for i in rules):
                raise ValueError('HTTP attack family match missing')
        elif name == 'invalid-json':
            if 200002 not in rules:
                raise ValueError('HTTP malformed JSON rejection match missing')
        elif rules:
            raise ValueError('unexpected HTTP fixture matches')
        observations[name] = item
    if set(observations) != set(HTTP_BODY_CASES):
        raise ValueError('missing HTTP body case')
    return [observations[name] for name in sorted(observations)]


def digest(path):
    with os.fdopen(IMAGE.regular_fd(path), 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def parse_native(text, binary_hash, *, official=False):
    receipts, passed = {}, set()
    for line in text.splitlines():
        if line.startswith('RECEIPT\t'):
            parts = line.split('\t')
            if len(parts) != 3 or parts[1] in receipts:
                raise ValueError('malformed/duplicate receipt')
            receipts[parts[1]] = parts[2]
        match = re.fullmatch(r'\s*--- PASS: (\S+) \([0-9.]+s\)', line)
        if match:
            if match[1] in passed or match[1] not in EXPECTED | GROUPS:
                raise ValueError('duplicate/unknown passed test')
            passed.add(match[1])
        if '--- SKIP:' in line or '--- FAIL:' in line:
            raise ValueError('native skipped/failed test')
    if (passed != EXPECTED | GROUPS or text.splitlines()[-1:] != ['PASS']
            or set(receipts) != {'os', 'uid', 'binary', 'kernel', 'kernel_sha256', 'patches'}
            or receipts['os'] != 'OpenBSD 7.9 amd64'
            or not re.fullmatch(r'[1-9][0-9]*', receipts['uid'])
            or receipts['binary'] != binary_hash
            or not re.fullmatch(r'[0-9a-f]{64}', receipts['kernel_sha256'])
            or not receipts['kernel']
            or receipts['patches'].split(',') != PATCHES.installed_ids(official=official)):
        raise ValueError('incomplete/mismatched native receipts or test set')
    return {'receipts': receipts, 'cases': sorted(EXPECTED), 'case_count': len(EXPECTED), 'crs_corpus': parse_crs_corpus(text), 'body_admission': parse_body_admission(text), 'body_http': parse_http_body(text)}


class Guest:
    def __init__(self, config, expires):
        self.config = config
        self.expires = expires

    def remaining(self, maximum):
        remaining = self.expires - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('total native deadline exhausted')
        return min(maximum, remaining)

    def call(self, command, data=None, seconds=15, output=None, stream=None):
        kwargs = {'timeout': self.remaining(seconds), 'stderr': subprocess.STDOUT if output else subprocess.PIPE,
                  'stdout': output if output else subprocess.PIPE}
        if stream:
            kwargs['stdin'] = stream
        else:
            kwargs['input'] = data
        return subprocess.run(['ssh', '-F', str(self.config), 'fixture', command], **kwargs)

    def require(self, command, data=None, seconds=15):
        response = self.call(command, data=data, seconds=seconds)
        if response.returncode:
            raise RuntimeError(f'guest command failed ({response.returncode}): {response.stderr.decode(errors="replace")}')
        return response.stdout

    def wait(self, command, predicate, seconds):
        deadline = min(self.expires, time.monotonic() + seconds)
        while time.monotonic() < deadline:
            response = self.call(command, seconds=min(10, deadline - time.monotonic()))
            if response.returncode == 0 and predicate(response.stdout):
                return response.stdout
            time.sleep(min(2, max(0, deadline - time.monotonic())))
        raise TimeoutError('native readiness deadline exhausted')


def rotate(guest, port, work, bootstrap):
    key = work / 'fixture.key'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
                   check=True, capture_output=True, timeout=guest.remaining(15))
    guest.require('set -eu; umask 077; mkdir -p /root/.ssh; cat > /root/.ssh/authorized_keys',
                  data=key.with_suffix('.key.pub').read_bytes())
    ssh_config(guest.config, port, key, work)
    guest.require('true')
    guest.require('sh -s', data=SSH_HARDEN)
    guest.wait('true', lambda _: True, 45)
    old = work / 'bootstrap-rejection.conf'
    ssh_config(old, port, bootstrap, work)
    verify_rejection(Guest(old, guest.expires).call('true'))
    guest.require('true')
    return True


def patch_guest(guest, work, patch_seconds=600, official=False):
    if type(patch_seconds) is not int or patch_seconds not in (600, 1200):
        raise ValueError("unreviewed native patch budget")
    cache = PATCHES.verify()
    script, applicability = PATCHES.guest_script(official, cache)
    installed = 31 if official else 34
    archive = work / 'patch-mirror.tar'
    with tarfile.open(archive, 'w') as bundle:
        for name in PATCHES.expected_files():
            bundle.add(cache / name, arcname='syspatch/7.9/amd64/' + name, recursive=False)
    with archive.open('rb') as stream:
        response = guest.call('set -eu; mkdir /var/aegvium-lab-mirror; '
                              'chmod 755 /var/aegvium-lab-mirror; '
                              'tar -xpf - -C /var/aegvium-lab-mirror; '
                              'chmod -R a+rX /var/aegvium-lab-mirror', stream=stream, seconds=180)
    if response.returncode:
        raise RuntimeError('patch mirror transfer failed')
    archive.unlink()
    with (work / 'patch.log').open('wb') as output:
        response = guest.call('sh -s', data=script,
                              seconds=patch_seconds, output=output)
    if response.returncode or any(marker not in (work / 'patch.log').read_bytes() for marker in (
            b'PATCH\tsignature\tVERIFIED', f'PATCH\tinstalled\t{installed}'.encode(), b'PATCH\tpending\t0')):
        raise RuntimeError('native patch authentication/installation failed; see patch.log')
    if official and b'PATCH\tinapplicable\t3' not in (work / 'patch.log').read_bytes():
        raise RuntimeError('stock absent-set admission incomplete')
    before = guest.require('sysctl -n kern.boottime')
    guest.require("nohup sh -c 'sleep 2; reboot' >/var/aegvium-lab-reboot.log 2>&1 </dev/null &")
    after = guest.wait('sysctl -n kern.boottime', lambda value: value != before, 240)
    guest.require('test "$(uname -srm)" = "OpenBSD 7.9 amd64"')
    return {'signature_verified': True, 'authenticated_archives': 34, 'installed': installed, 'pending': 0,
            'applicability': applicability,
            'manifest_sha256': PATCHES.PINS['manifest_sha256'],
            'public_key_sha256': PATCHES.PINS['public_key_sha256'],
            'log_sha256': digest(work / 'patch.log'),
            'boot_before': before.decode().strip(), 'boot_after': after.decode().strip()}


def engine_guest(guest, work, binary, binary_hash, *, official=False):
    with binary.open('rb') as stream:
        transferred = guest.call('set -eu; mkdir /var/aegvium-lab; chmod 755 /var/aegvium-lab; '
                                 'cat > /var/aegvium-lab/engine.test; chmod 555 /var/aegvium-lab/engine.test',
                                 stream=stream, seconds=120)
    if transferred.returncode:
        raise RuntimeError('engine transfer failed')
    script = (ROOT / 'tools/native/engine-repeat.sh').read_bytes().replace(b'BINARY_SHA256', binary_hash.encode())
    with (work / 'native.log').open('wb') as output:
        response = guest.call('sh -s', data=script, seconds=180, output=output)
    if response.returncode:
        raise RuntimeError(f'native engine test failed ({response.returncode}); see native.log')
    return {**parse_native((work / 'native.log').read_text(), binary_hash, official=official),
            'log_sha256': digest(work / 'native.log')}



def parse_build(text, source_hash, program=False):
    values = {}
    for line in text.splitlines():
        if line.startswith('BUILD\t'):
            parts = line.split('\t')
            if len(parts) != 3 or parts[1] in values:
                raise ValueError('invalid native build receipt')
            values[parts[1]] = parts[2]
    required={'compiler','source','uid','binary','checker'} | ({'program'} if program else set())
    if (set(values) != required
            or not re.fullmatch(r'[1-9][0-9]*', values['uid'])
            or any(not re.fullmatch('[0-9a-f]{64}', values[name]) for name in required-{'uid'})
            or values['source'] != source_hash):
        raise ValueError('native source build receipts incomplete')
    return values


ENGINE_POST_BUILD_SECONDS = 240
COMPANION_POST_BUILD_SECONDS = ENGINE_POST_BUILD_SECONDS + 180
COMPANION_MIN_KIB = {'home': 1792 * 1024, 'var': 192 * 1024}


def installed_hash_checks(values):
    paths = {'binary': '/var/aegvium-lab/engine.test', 'checker': '/var/aegvium-lab-readycheck'}
    if 'program' in values:
        paths['program'] = '/var/aegvium-lab-proxy'
    return '; '.join(f'test "$(sha256 -q {path})" = "{values[key]}"' for key, path in paths.items())



def source_build_guest(guest, work, inputs, program=False, build_seconds=1200, *, stock=None):
    if type(build_seconds) is not int or build_seconds not in (1200, 2400):
        raise ValueError("unreviewed native build budget")
    build_dir = '/var/aegvium-build'
    if stock is not None:
        if build_seconds != 1200:
            raise ValueError('unsupported stock engine build')
        available = LIFECYCLE.stock_capacity(guest)
        minimum = COMPANION_MIN_KIB if program else LIFECYCLE.STOCK_MIN_KIB
        stock.update(available_kib=available, minimum_kib=minimum)
        if any(available[k] < v for k, v in minimum.items()):
            raise ValueError('insufficient stock engine build capacity')
        for name in ('compiler', 'source'):
            if digest(inputs[name]) != inputs[name + '_sha256']:
                raise ValueError('stock engine build input changed')
        build_dir = '/home/aegvium-build'
    guest.require(f'set -eu; mkdir {build_dir}; chmod 755 {build_dir}')
    for name, asset in (('go.tar.gz', inputs['compiler']), ('source.tar.gz', inputs['source'])):
        with asset.open('rb') as stream:
            response = guest.call(f'set -eu; cat > {build_dir}/' + name,
                                  stream=stream, seconds=180)
        if response.returncode:
            raise RuntimeError('native build input transfer failed')
    script = (ROOT / 'tools/native/source-build.sh').read_bytes()
    script = script.replace(b'BUILD_DIRECTORY', build_dir.encode())
    script = script.replace(b'EXECUTABLE_SHA256', inputs['compiler_executable_sha256'].encode())
    script = script.replace(b'COMPILER_SHA256', inputs['compiler_sha256'].encode())
    script = script.replace(b'SOURCE_SHA256', inputs['source_sha256'].encode())
    script = script.replace(b'BUILD_LAB_PROGRAM', b'1' if program else b'0')
    log = work / 'build.log'
    if stock is not None:
        required = build_seconds + (COMPANION_POST_BUILD_SECONDS if program else ENGINE_POST_BUILD_SECONDS)
        stock.update(required_remaining_seconds=required, budget_reserved=guest.remaining(required) >= required)
        if not stock['budget_reserved']:
            raise TimeoutError('stock engine build reserve unavailable')
    started = time.monotonic()
    with log.open('wb') as output:
        response = guest.call('sh -s', data=script, seconds=build_seconds, output=output)
    if stock is not None:
        stock.update(build_seconds=round(time.monotonic() - started, 3), build_log_sha256=digest(log))
    if response.returncode:
        raise RuntimeError(f'native source build failed ({response.returncode}); see build.log')
    values = parse_build(log.read_text(), inputs['source_sha256'], program)
    if stock is not None:
        if values['compiler'] != inputs['compiler_executable_sha256'] or values['uid'] != '32767':
            raise ValueError('stock engine compiler or builder mismatch')
        stock['build_receipts'] = values
    engine = '/var/aegvium-lab/engine.test'
    checker = '/var/aegvium-lab-readycheck'
    verify = installed_hash_checks(values)
    install = ('set -eu; mkdir /var/aegvium-lab; chmod 755 /var/aegvium-lab; '
               f'cp {build_dir}/output/engine.test {engine}; '
               f'cp {build_dir}/output/readycheck {checker}; ')
    outputs = f'{engine} {checker}'
    if program:
        install += f'cp {build_dir}/output/labproxy /var/aegvium-lab-proxy; '
        outputs += ' /var/aegvium-lab-proxy'
    guest.require(install + f'chown root:wheel {outputs}; chmod 555 {outputs}; ' + verify)
    if stock is not None:
        stock['installed_verified'] = True
    repeat = (ROOT / 'tools/native/engine-repeat.sh').read_bytes().replace(b'BINARY_SHA256', values['binary'].encode())
    with (work / 'native.log').open('wb') as output:
        response = guest.call('sh -s', data=repeat, seconds=180, output=output)
    if stock is not None:
        stock.update(repeat_returncode=response.returncode, repeat_log_sha256=digest(work / 'native.log'))
    if response.returncode:
        raise RuntimeError('native-built test execution failed; see native.log')
    native = parse_native((work / 'native.log').read_text(), values['binary'], official=stock is not None)
    if native['receipts']['uid'] != values['uid']:
        raise ValueError('native builder/execution UID mismatch')
    if stock is not None:
        if native['case_count'] != 163 or native['receipts']['binary'] != values['binary']:
            raise ValueError('stock engine execution mismatch')
        guest.require('set -eu; ' + verify)
        stock['post_verified'] = True
    return {'build_receipts': values, 'build_log_sha256': digest(log),
            **native, 'log_sha256': digest(work / 'native.log')}


def parse_connector_build(text, source_hash, compiler_hash):
    values = {}
    for line in text.splitlines():
        if line.startswith('CBUILD\t'):
            parts = line.split('\t')
            if len(parts) != 3 or parts[1] in values:
                raise ValueError('malformed/duplicate connector build receipt')
            values[parts[1]] = parts[2]
    if (set(values) != {'os', 'version', 'compiler', 'source', 'uid', 'binary'}
            or values.get('os') != 'OpenBSD 7.9 amd64' or values.get('version') != 'go1.27.5'
            or values.get('uid') != '32767' or values.get('source') != source_hash or values.get('compiler') != compiler_hash
            or any(not re.fullmatch('[0-9a-f]{64}', values.get(k, '')) for k in ('compiler', 'source', 'binary'))):
        raise ValueError('incomplete/mismatched connector native build')
    return values


CONNECTOR_MIN_KIB = {'home': 1792 * 1024, 'var': 192 * 1024}


def connector_build_guest(guest, work, inputs, *, official=False):
    build_dir = '/var/aegvium-connector-build'
    capacity = {}
    if official:
        available = LIFECYCLE.stock_capacity(guest)
        if any(available[key] < minimum for key, minimum in CONNECTOR_MIN_KIB.items()):
            raise ValueError('insufficient stock connector build capacity')
        capacity = {'available_kib': available, 'minimum_kib': CONNECTOR_MIN_KIB}
        build_dir = '/home/aegvium-connector-build'
        for name in ('compiler', 'source'):
            if digest(inputs[name]) != inputs[name + '_sha256']:
                raise ValueError('stock connector build input changed')
    guest.require(f'set -eu; mkdir {build_dir}; chmod 755 {build_dir}')
    for name, asset in (('go.tar.gz', inputs['compiler']), ('source.tar.gz', inputs['source'])):
        with asset.open('rb') as stream:
            response = guest.call(f'set -eu; cat > {build_dir}/' + name, stream=stream, seconds=180)
        if response.returncode:
            raise RuntimeError('connector native source transfer failed')
    script = (ROOT / 'tools/native/connector-build.sh').read_bytes()
    script = script.replace(b'BUILD_DIRECTORY', build_dir.encode())
    script = script.replace(b'EXECUTABLE_SHA256', inputs['compiler_executable_sha256'].encode())
    script = script.replace(b'COMPILER_SHA256', inputs['compiler_sha256'].encode()).replace(b'SOURCE_SHA256', inputs['source_sha256'].encode())
    log = work / 'connector-build.log'
    started = time.monotonic()
    with log.open('wb') as output:
        response = guest.call('sh -s', data=script, seconds=3000, output=output)
    if response.returncode:
        raise RuntimeError('connector native compilation failed; partial build log retained')
    values = parse_connector_build(log.read_text(), inputs['source_sha256'], inputs['compiler_executable_sha256'])
    guest.require('set -eu; mkdir /var/aegvium-connector; chmod 755 /var/aegvium-connector; '
                  f'cp {build_dir}/output/compare.test /var/aegvium-connector/compare.test; '
                  'chown root:wheel /var/aegvium-connector/compare.test; '
                  'chmod 555 /var/aegvium-connector/compare.test; '
                  'test "$(sha256 -q /var/aegvium-connector/compare.test)" = "' + values['binary'] + '"')
    return {**capacity, 'receipts': values, 'installed_verified': True, 'seconds': round(time.monotonic() - started, 3),
            'build_log_sha256': digest(log)}


def relayd_inputs():
    profile = (ROOT / 'research/relayd/ingress.conf').read_bytes()
    reference = b'    protocol "inspection_ingress"'
    if profile.count(reference) != 1:
        raise ValueError('reviewed protocol reference mismatch')
    return {'ingress.conf': profile,
            'missing-protocol.conf': profile.replace(reference, b'    protocol "missing"'),
            'bad-syntax.conf': profile + b'unsupported_aegvium_option\n'}


def parse_relayd(text, profile_hash):
    receipts = {}
    for line in text.splitlines():
        if line.startswith('RELAYD\t'):
            parts = line.split('\t')
            if len(parts) != 3 or parts[1] in receipts:
                raise ValueError('malformed/duplicate relayd receipt')
            receipts[parts[1]] = parts[2]
    expected = {'valid': 'accepted', 'missing-protocol': 'rejected', 'bad-syntax': 'rejected',
                'no-daemon': 'verified-before-after', 'no-listener': 'verified-before-after',
                'no-control-socket': 'verified-before-after', 'uid': '0', 'profile': profile_hash}
    hashes = {'binary', 'valid-log', 'missing-log', 'bad-log'}
    if (set(receipts) != set(expected) | hashes
            or any(receipts.get(name) != value for name, value in expected.items())
            or any(not re.fullmatch('[0-9a-f]{64}', receipts[name]) for name in hashes)):
        raise ValueError('incomplete/mismatched relayd configtest receipts')
    return receipts


def relayd_config_guest(guest, work):
    inputs = relayd_inputs()
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in inputs.items()}
    guest.require('set -eu; umask 077; mkdir /var/aegvium-relayd')
    for name, data in inputs.items():
        guest.require('set -eu; cat > /var/aegvium-relayd/' + name, data=data)
    script = (ROOT / 'tools/native/relayd-config.sh').read_bytes()
    for token, name in ((b'PROFILE_SHA256', 'ingress.conf'), (b'MISSING_SHA256', 'missing-protocol.conf'),
                        (b'BAD_SHA256', 'bad-syntax.conf')):
        script = script.replace(token, hashes[name].encode())
    log = work / 'relayd-config.log'
    with log.open('wb') as output:
        response = guest.call('sh -s', data=script, seconds=60, output=output)
    if response.returncode:
        raise RuntimeError('relayd configtest failed; see relayd-config.log')
    return {'mode': 'syntax-only; daemon never started', 'input_sha256': hashes,
            'receipts': parse_relayd(log.read_text(), hashes['ingress.conf']), 'log_sha256': digest(log)}


def contract_inputs():
    inputs = {'profile.conf': (ROOT / 'research/relayd/checker-contract.conf').read_bytes()}
    for name, action in (('up', 'exit 1'), ('down', 'exit 0'), ('positive', 'exit 2'), ('signal', 'kill -TERM $$')):
        inputs[name + '.sh'] = ('#!/bin/sh\n# SPDX-License-Identifier: BSD-3-Clause\n'
                               'id -u > /var/aegvium-contract/uid/' + name + '\n' + action + '\n').encode()
    return inputs


def parse_contract(text, profile_hash, checker_hash):
    receipts = {}
    for line in text.splitlines():
        if line.startswith('CONTRACT\t'):
            parts = line.split('\t')
            if len(parts) != 3 or parts[1] in receipts:
                raise ValueError('malformed/duplicate contract receipt')
            receipts[parts[1]] = parts[2]
    expected = {'syntax': 'accepted', 'up': 'up', 'down': 'down', 'positive': 'up',
                'signal': 'down', 'missing': 'down', 'checker': 'down', 'cleanup': 'verified',
                'profile': profile_hash, 'checker-sha': checker_hash}
    hashes = {'relayd', 'states-log', 'syntax-log', 'daemon-log'}
    if (set(receipts) != set(expected) | hashes | {'script-uid'}
            or any(receipts.get(k) != v for k, v in expected.items())
            or not re.fullmatch('[1-9][0-9]*', receipts.get('script-uid', ''))
            or any(not re.fullmatch('[0-9a-f]{64}', receipts[k]) for k in hashes)):
        raise ValueError('incomplete/mismatched relayd checker contract receipts')
    return receipts


def relayd_contract_guest(guest, work, checker_hash):
    inputs = contract_inputs()
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in inputs.items()}
    guest.require('set -eu; umask 022; mkdir /var/aegvium-contract; chmod 755 /var/aegvium-contract')
    for name, data in inputs.items():
        guest.require('set -eu; cat > /var/aegvium-contract/' + name, data=data)
        if name.endswith('.sh'):
            guest.require('chmod 555 /var/aegvium-contract/' + name)
    script = (ROOT / 'tools/native/relayd-checker-contract.sh').read_bytes()
    script = script.replace(b'CONTRACT_PROFILE_SHA256', hashes['profile.conf'].encode()).replace(b'CHECKER_SHA256', checker_hash.encode())
    log = work / 'relayd-contract.log'
    with log.open('wb') as output:
        response = guest.call('sh -s', data=script, seconds=120, output=output)
    if response.returncode:
        raise RuntimeError('relayd checker contract failed; see relayd-contract.log')
    return {'scope': 'script contract only; no backend/health listener or application traffic',
            'input_sha256': hashes, 'receipts': parse_contract(log.read_text(), hashes['profile.conf'], checker_hash),
            'log_sha256': digest(log)}


TRAFFIC_CASES = {'TestRelaydTraffic/' + name for name in (
    'direct-benign-get', 'direct-benign-post', 'direct-uri-denied', 'direct-body-denied',
    'relayd-benign-get', 'relayd-benign-post', 'relayd-uri-denied', 'relayd-body-denied',
    'inspection-loss', 'recovery', 'tcp-inspection-loss', 'tcp-recovery')} | {
    'TestRelaydTraffic/tcp-' + name for name in ('benign-get', 'benign-post', 'uri-denied', 'body-denied')} | {
    'TestRelaydTraffic/' + arm + '-' + name for arm in ('direct', 'relayd', 'tcp') for name in
    ('chunked-benign', 'chunked-denied', 'conflicting-length', 'mixed-framing-attack', 'pipeline-denied-benign', 'pipeline-benign-benign', 'serialized-denied-benign')} | {
    'TestRelaydTraffic/' + arm + '-' + name for arm in ('direct-longidle', 'relayd-longidle')
    for name in ('pipeline-denied-benign', 'pipeline-benign-benign', 'serialized-denied-benign')} | {
    'TestRelaydTraffic/' + arm + '-' + name for arm in ('direct', 'relayd')
    for name in ('wake-pipeline-denied-benign', 'wake-pipeline-benign-benign')} | {
    'TestRelaydTraffic/' + arm + '-recovery-head-post-' + mode
    for arm in ('direct', 'relayd', 'tcp') for mode in ('reuse', 'fresh')} | {
    'TestRelaydTraffic/tls-' + name for name in ('benign-get', 'benign-post', 'uri-denied', 'body-denied',
    'pipeline-denied-benign', 'pipeline-benign-benign', 'inspection-loss', 'recovery', 'reject-untrusted', 'reject-wrong-name')}


def parse_traffic(text, binary_hash, profile_hash, relayd_hash):
    receipts, passed = {}, set()
    for line in text.splitlines():
        if line.startswith('TRAFFIC\t'):
            parts = line.split('\t')
            if len(parts) != 3 or parts[1] in receipts:
                raise ValueError('malformed/duplicate traffic receipt')
            receipts[parts[1]] = parts[2]
        match = re.fullmatch(r'\s*--- PASS: (\S+) \([0-9.]+s\)', line)
        if match:
            if match[1] in passed or match[1] not in TRAFFIC_CASES | {'TestRelaydTraffic'}:
                raise ValueError('unknown/duplicate traffic case')
            passed.add(match[1])
        if '--- SKIP:' in line or '--- FAIL:' in line:
            raise ValueError('traffic skipped/failed test')
    if (set(receipts) != {'relayd', 'profile', 'binary', 'uid', 'cleanup', 'daemon-log', 'tls-cert', 'tls-cleanup'}
            or receipts.get('relayd') != relayd_hash or receipts.get('profile') != profile_hash
            or receipts.get('binary') != binary_hash or receipts.get('cleanup') != 'verified'
            or not re.fullmatch(r'[1-9][0-9]*', receipts.get('uid', ''))
            or not re.fullmatch('[0-9a-f]{64}', receipts.get('daemon-log', ''))
            or receipts.get('tls-cleanup') != 'verified'
            or not re.fullmatch('[0-9a-f]{64}', receipts.get('tls-cert', ''))
            or re.findall(r'tls-certificate sha256=([0-9a-f]{64})', text) != [receipts.get('tls-cert')]
            or passed != TRAFFIC_CASES | {'TestRelaydTraffic'} or text.splitlines().count('PASS') != 1):
        raise ValueError('incomplete/mismatched traffic results')
    return {'receipts': receipts, 'cases': sorted(TRAFFIC_CASES), 'case_count': len(TRAFFIC_CASES)}


def relayd_traffic_guest(guest, work, binary_hash, relayd_hash):
    profile = (ROOT / 'research/relayd/traffic.conf').read_bytes()
    profile_hash = hashlib.sha256(profile).hexdigest()
    guest.require('set -eu; cat > /var/aegvium-relayd/traffic.conf', data=profile)
    script = (ROOT / 'tools/native/relayd-traffic.sh').read_bytes()
    script = script.replace(b'TRAFFIC_PROFILE_SHA256', profile_hash.encode()).replace(b'BINARY_SHA256', binary_hash.encode())
    log = work / 'relayd-traffic.log'
    with log.open('wb') as output:
        response = guest.call('sh -s', data=script, seconds=150, output=output)
    if response.returncode:
        raise RuntimeError('relayd traffic experiment failed; see relayd-traffic.log')
    return {**parse_traffic(log.read_text(), binary_hash, profile_hash, relayd_hash), 'log_sha256': digest(log)}

def bound_child_storage():
    # Applies to supervisor/QEMU only. The snapshot stays in the private run.
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024**3, 4 * 1024**3))


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def stock_abort(report, case):
    """Only record an observation once its exact prerequisite has completed."""
    report['stock_failure_observed'] = case
    raise RuntimeError('stock failure checkpoint: ' + case)


def observe_guest_exit(guest, report):
    response = guest.call("su -m nobody -c 'id -u && exit 42'")
    if response.returncode != 42 or response.stdout != b'32767\n' or response.stderr:
        raise RuntimeError('unexpected stock guest exit evidence')
    report['guest_exit'] = {'uid': 32767, 'returncode': 42}
    stock_abort(report, 'guest-exit')


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inject-failure', choices=('boot', 'ssh', 'auth', 'transfer', 'test'))
    parser.add_argument('--stock-failure', action='append', choices=('ssh', 'transfer', 'test', 'guest-exit'))
    parser.add_argument('--source-build', action='store_true')
    parser.add_argument('--lifecycle-components', action='store_true')
    parser.add_argument('--official-baseline', action='store_true')
    parser.add_argument('--lifecycle-source-build', action='store_true')
    parser.add_argument('--relayd-config', action='store_true')
    parser.add_argument('--lab-proxy', action='store_true')
    parser.add_argument('--lab-tls', action='store_true')
    parser.add_argument('--sender-containment', action='store_true')
    parser.add_argument('--client-identity', action='store_true')
    parser.add_argument('--backend-isolation', action='store_true')
    parser.add_argument('--request-wire', action='store_true')
    parser.add_argument('--connector-comparison', action='store_true')
    parser.add_argument('--matched-resources', action='store_true')
    parser.add_argument('--stock-identity', action='store_true')
    parser.add_argument('--protocol-comparison', action='store_true')
    parser.add_argument('--configured-caddy', action='store_true')
    parser.add_argument('--connector-source-build', action='store_true')
    parser.add_argument('--relayd-body', action='store_true')
    parser.add_argument('--relayd-traffic', action='store_true')
    parser.add_argument('--relayd-contract', action='store_true')
    parser.add_argument('--relayd-signals', action='store_true')
    parser.add_argument('--relayd-generations', action='store_true')
    parser.add_argument('--relayd-checker-replacements', action='store_true')
    parser.add_argument('--relayd-health-faults', action='store_true')
    parser.add_argument('--relayd-wiring', action='store_true')
    args = parser.parse_args()
    if args.stock_failure and (len(args.stock_failure) != 1 or not args.official_baseline):
        parser.error('select one stock failure with --official-baseline')
    stock_case = args.stock_failure[0] if args.stock_failure else None
    component_mode = args.lifecycle_components or args.lifecycle_source_build or stock_case is not None
    stock_connector = args.official_baseline and args.connector_source_build and args.connector_comparison
    stock_caddy = stock_connector and args.configured_caddy and args.lab_proxy
    if args.stock_identity and not (stock_caddy and args.protocol_comparison):
        parser.error('stock identity requires the complete protocol profile')
    if args.protocol_comparison and not args.matched_resources:
        parser.error('protocol comparison requires the complete matched profile')
    if args.matched_resources and not stock_caddy:
        parser.error('matched resources require the complete stock configured profile')
    stock_engine = args.official_baseline and args.source_build
    stock_companion = stock_engine and args.lab_proxy
    if stock_engine:
        if sum(bool(value) for value in vars(args).values()) != (3 if stock_companion else 2):
            parser.error('stock engine build excludes all other studies')
    elif stock_connector:
        if sum(bool(value) for value in vars(args).values()) != (5 if stock_caddy else 3) + int(args.matched_resources) + int(args.protocol_comparison) + int(args.stock_identity):
            parser.error('select the stock connector alone or with both lab-proxy and configured-caddy')
    elif args.official_baseline and not component_mode:
        parser.error('official baseline requires one supported stock profile')
    if component_mode and sum(bool(value) for key, value in vars(args).items() if key != 'official_baseline') != 1:
        parser.error('select one exclusive lifecycle mode; no injection or other study')
    if sum((args.relayd_wiring, args.relayd_health_faults, args.relayd_checker_replacements, args.relayd_generations)) > 1:
        parser.error('select one connected wiring study')
    if args.connector_source_build and (not args.connector_comparison or args.source_build):
        parser.error('connector-source-build requires connector-comparison and excludes engine source-build')
    if args.configured_caddy and not args.connector_comparison:
        parser.error('configured-caddy requires connector-comparison')
    if args.lab_tls and (not args.lab_proxy or not args.source_build):
        parser.error('lab-tls requires lab-proxy and engine source-build')
    if args.sender_containment and not args.lab_tls:
        parser.error('sender-containment requires the native lab-tls profile')
    if args.client_identity and not args.sender_containment:
        parser.error('client-identity requires sender-containment')
    if args.backend_isolation and not args.client_identity:
        parser.error('backend-isolation requires client-identity')
    if args.request_wire and not args.backend_isolation:
        parser.error('request-wire requires backend-isolation')
    os.umask(0o077)
    if git('status', '--porcelain'):
        raise ValueError('native evidence requires a clean committed candidate')
    baseline = BASELINES.select(ROOT, PINS, args.official_baseline)
    image = baseline['image']
    if digest(image) != baseline['image_sha256'] or image.stat().st_mode & 0o777 != 0o400:
        raise ValueError('independent base admission mismatch')
    bootstrap = baseline['bootstrap']
    BASELINES.verify_bootstrap(baseline, digest)
    PATCHES.verify()
    binary = ROOT / '.tools/research/coraza-openbsd-amd64.test'
    # Always derive the executable from this clean candidate, never stale cache.
    subprocess.run(['make', 'research-cross', 'research-readycheck-cross'], cwd=ROOT, check=True, timeout=180)
    if component_mode:
        subprocess.run(['make', 'research-lifecycle-cross'], cwd=ROOT, check=True, timeout=180)
    if args.lab_proxy:
        subprocess.run(['make', 'research-labproxy-cross'], cwd=ROOT, check=True, timeout=180)
    if args.relayd_signals:
        subprocess.run(['make', 'research-signalobserve-cross'], cwd=ROOT, check=True, timeout=180)
    if args.connector_comparison:
        subprocess.run(['make', 'research-connector-cross'], cwd=ROOT, check=True, timeout=600)
    binary_hash = digest(binary)
    work = ROOT / '.tools/native-runs' / str(uuid.uuid4())
    work.mkdir(parents=True, mode=0o700)
    build_inputs = BUILD.package(work) if args.source_build or args.lifecycle_source_build else None
    connector_inputs = BUILD.connector_package(work) if args.connector_source_build else None
    source = {name: digest(ROOT / name) for name in git('ls-files').splitlines()}
    duration = 3600 if args.connector_source_build or args.lab_tls else LIFECYCLE.GUEST_SECONDS if args.lifecycle_source_build or stock_engine else 1800 if args.source_build else (1500 if args.relayd_health_faults or args.relayd_checker_replacements or args.relayd_generations else 1200 if args.relayd_wiring else 900)
    report = {'schema': 1, 'commit': git('rev-parse', 'HEAD'), 'tree': git('rev-parse', 'HEAD^{tree}'),
              'scope': 'ordinary-lifecycle-components-native-build' if args.lifecycle_source_build else 'ordinary-lifecycle-components' if args.lifecycle_components else 'existing-requested-profile',
              'lifecycle_source_build_requested': args.lifecycle_source_build,
              'lifecycle_components_requested': args.lifecycle_components,
              'source': source, 'started': datetime.now(timezone.utc).isoformat(),
              'configured_caddy_requested': args.configured_caddy, 'connector_native_build_requested': args.connector_source_build, 'connector_comparison_requested': args.connector_comparison, 'request_wire_requested': args.request_wire, 'backend_isolation_requested': args.backend_isolation, 'client_identity_requested': args.client_identity, 'sender_containment_requested': args.sender_containment, 'lab_tls_requested': args.lab_tls, 'lab_proxy_requested': args.lab_proxy, 'relayd_body_requested': args.relayd_body, 'binary_sha256': binary_hash, 'native_build': False, 'native_build_requested': args.source_build, 'relayd_config_requested': args.relayd_config or args.relayd_traffic, 'relayd_traffic_requested': args.relayd_traffic, 'relayd_generations_requested': args.relayd_generations, 'relayd_checker_replacements_requested': args.relayd_checker_replacements, 'relayd_health_faults_requested': args.relayd_health_faults, 'relayd_wiring_requested': args.relayd_wiring, 'relayd_signals_requested': args.relayd_signals, 'relayd_contract_requested': args.relayd_contract, 'passed': False,
              'host_go': subprocess.check_output([str(ROOT / '.tools/go/bin/go'), 'version'], text=True).strip(),
              'baseline': {key: value for key, value in baseline.items() if key not in ('image', 'bootstrap', 'bootstrap_private_sha256')},
              'image_sha256': baseline['image_sha256'], 'injected_failure': args.inject_failure,
              'profile': {'cpu': 2, 'ram_mib': 2048, 'acceleration': 'TCG', 'deadline_seconds': duration,
                          'patch_deadline_seconds': 1200 if args.sender_containment else 600,
                          'post_build_reserve_seconds': LIFECYCLE.POST_BUILD_SECONDS if args.lifecycle_source_build else None,
                          'native_build_deadline_seconds': 2400 if args.lab_tls else 1200 if args.source_build or args.lifecycle_source_build else None,
                          'network': 'restrict=on; dynamic loopback-only SSH; no guest egress'}}
    if stock_engine:
        report['scope'] = 'stock-native-engine'
        report['profile']['post_build_reserve_seconds'] = ENGINE_POST_BUILD_SECONDS
        report['stock_engine'] = {'host_cross_checker_sha256': digest(ROOT / '.tools/research/readycheck-openbsd-amd64')}
    if stock_companion:
        report['scope'] = 'stock-native-companion'
        report['profile']['post_build_reserve_seconds'] = COMPANION_POST_BUILD_SECONDS
        report['stock_engine']['host_cross_program_sha256'] = digest(ROOT / '.tools/research/labproxy-openbsd-amd64')
    if stock_connector:
        report['scope'] = 'stock-native-connector'
        report['profile']['connector_build_deadline_seconds'] = 3000
    if stock_caddy:
        report['scope'] = 'stock-matched-resources' if args.matched_resources else 'stock-configured-caddy'
        if args.protocol_comparison:
            report['scope'] = 'stock-client-identity' if args.stock_identity else 'stock-protocol-comparison'
        report['stock_caddy'] = {
            'host_cross_connector_sha256': digest(ROOT / '.tools/research/connector-openbsd-amd64.test'),
            'host_cross_program_sha256': digest(ROOT / '.tools/research/labproxy-openbsd-amd64')}
    if stock_case:
        report['scope'] = 'stock-failure-only'
        report['stock_failure_requested'] = stock_case
    if build_inputs:
        report['native_build_inputs'] = {key: value for key, value in build_inputs.items() if key not in ('compiler', 'source')}
    if connector_inputs:
        report['connector_build_inputs'] = {key: value for key, value in connector_inputs.items() if key not in ('compiler', 'source')}
    progress = PROGRESS.Journal(work / 'progress.json', work.name, report['commit'], report['tree'], PROGRESS.plan(args))
    supervisor = None
    expires = time.monotonic() + duration
    try:
        with progress.stage('guest_boot'):
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1', 0))
                port = reservation.getsockname()[1]
            config = work / 'ssh.conf'
            ssh_config(config, port, bootstrap, work)
            command = qemu_command(image, port, work)
            report['qemu_version'] = subprocess.check_output([command[0], '--version'], text=True).splitlines()[0]
            report['qemu_sha256'] = digest(Path(command[0]).resolve())
            with (work / 'qemu.log').open('wb') as output:
                supervisor = subprocess.Popen([sys.executable, str(ROOT / 'tools/lab-supervisor.py'),
                                               str(work / 'teardown.json'), str(duration), '--', *command],
                                              stdin=subprocess.PIPE, stdout=output, stderr=output,
                                              env={**os.environ, 'TMPDIR': str(work)},
                                              preexec_fn=bound_child_storage)
            print(f'Native run: {work}\nWaiting for restricted guest boot...', flush=True)
            if args.inject_failure == 'boot':
                raise RuntimeError('injected boot failure after owned launch')
            guest = Guest(config, expires)
            identity = guest.wait('uname -srm', lambda value: value.strip() == b'OpenBSD 7.9 amd64', 240)
            if stock_case:
                report['stock_guest_os'] = identity.strip().decode('ascii')
            if stock_case == 'ssh':
                stock_abort(report, 'ssh')
            if args.inject_failure == 'ssh':
                raise RuntimeError('injected SSH failure after readiness')
        with progress.stage('fresh_access'):
            report['bootstrap_revoked'] = rotate(guest, port, work, bootstrap)
            print('Fresh access verified; public bootstrap authentication rejected.', flush=True)
            if args.inject_failure == 'auth':
                raise RuntimeError('injected authentication-stage failure')
        with progress.stage('patch_refresh'):
            print('Authenticating and applying reviewed patch set in owned guest...', flush=True)
            report['patch_refresh'] = patch_guest(guest, work, patch_seconds=1200 if args.sender_containment else 600, official=args.official_baseline)
            if args.inject_failure == 'transfer':
                raise RuntimeError('injected transfer-stage failure')
        if args.relayd_config or args.relayd_traffic:
            with progress.stage('relayd_config'):
                print('Validating stock relayd configuration without starting daemon...', flush=True)
                report['relayd_config'] = relayd_config_guest(guest, work)
        if args.sender_containment:
            with progress.stage('sender_preparation'):
                print('Parsing owned sender PF policies and recording restoration inputs...', flush=True)
                report['sender_preparation'] = SENDER.prepare_guest(guest, work)
        if args.backend_isolation:
            with progress.stage('backend_preparation'):
                print('Parsing separate backend policies and foreign principal...', flush=True)
                report['backend_preparation'] = BACKEND_ISOLATION.prepare_guest(guest, work)
        if args.lifecycle_source_build:
            with progress.stage('lifecycle_build'):
                print('Offline compilation of ordinary lifecycle components started.', flush=True)
                report['lifecycle_build'] = LIFECYCLE.build_guest(guest, work, build_inputs, official=args.official_baseline)
                if not report['lifecycle_build']['admitted']:
                    raise RuntimeError('lifecycle compilation failed; partial counts/hash retained')
                report['native_build'] = True
        with progress.stage('native'):
            if args.lifecycle_source_build:
                report['native'] = LIFECYCLE.execute_guest(guest, work, report['lifecycle_build']['hashes'])
                report['native']['native_source_build'] = True
                if not report['native']['admitted']:
                    raise RuntimeError('native-built lifecycle component admission failed')
            elif args.lifecycle_components or stock_case:
                control = ROOT / '.tools/research/labcontrol-openbsd-amd64.test'
                if stock_case in ('transfer', 'guest-exit'):
                    report['transfer_hashes'] = LIFECYCLE.transfer_guest(guest, binary, binary_hash, control, digest(control))
                    if stock_case == 'transfer':
                        stock_abort(report, 'transfer')
                    observe_guest_exit(guest, report)
                report['native'] = LIFECYCLE.guest_run(guest, work, binary, binary_hash, control, digest(control))
                if not report['native']['admitted']:
                    raise RuntimeError('ordinary lifecycle component admission failed; partial counts/hash retained')
            elif args.source_build:
                print('Offline unprivileged native compilation started.', flush=True)
                report['native'] = source_build_guest(
                    guest, work, build_inputs, program=args.lab_proxy,
                    build_seconds=2400 if args.lab_tls else 1200, stock=report['stock_engine'] if stock_engine else None)
                report['native_build'] = True
                checker_hash = report['native']['build_receipts']['checker']
                report['checker'] = {'sha256': checker_hash, 'installed_verified': True,
                                     'host_cross_built': False, 'native_built': True}
            else:
                checker = ROOT / '.tools/research/readycheck-openbsd-amd64'
                checker_hash = digest(checker)
                with checker.open('rb') as stream:
                    response = guest.call('set -eu; cat > /var/aegvium-lab-readycheck; chmod 555 /var/aegvium-lab-readycheck', stream=stream, seconds=120)
                if response.returncode:
                    raise RuntimeError('checker transfer failed')
                guest.require('test "$(sha256 -q /var/aegvium-lab-readycheck)" = "' + checker_hash + '"')
                report['checker'] = {'sha256': checker_hash, 'transfer_verified': True, 'host_cross_built': True}
                report['native'] = engine_guest(guest, work, binary, binary_hash, official=stock_connector)
        if args.relayd_wiring or args.relayd_health_faults or args.relayd_checker_replacements or args.relayd_generations:
            with progress.stage('relayd_wiring'):
                print('Running connected readiness/forwarding matrix...', flush=True)
                report['relayd_wiring'] = WIRING.guest_run(guest, work, report['native']['receipts']['binary'], checker_hash, faults=args.relayd_health_faults, replacements=args.relayd_checker_replacements, generations=args.relayd_generations)
                if not report['relayd_wiring']['admitted']:
                    raise RuntimeError('connected wiring admission failed; partial receipts retained')
        if args.relayd_signals:
            with progress.stage('relayd_signals'):
                print('Running isolated plain/instrumented signal comparison...', flush=True)
                observer = ROOT / '.tools/research/signalobserve-openbsd-amd64'
                report['relayd_signals'] = SIGNALS.guest_run(guest, work, observer, digest(observer))
                if not report['relayd_signals']['admitted']:
                    raise RuntimeError('native signal comparison failed; partial receipts retained')
        if args.relayd_contract:
            with progress.stage('relayd_contract'):
                print('Running isolated stock-relayd script contract controls...', flush=True)
                report['relayd_contract'] = relayd_contract_guest(guest, work, checker_hash)
        if args.lab_proxy:
            with progress.stage('lab_proxy'):
                built = report['native'].get('build_receipts', {})
                program_hash = built.get('program')
                if args.source_build and not program_hash:
                    raise ValueError('missing native companion output')
                result = LAB_PROXY.guest_run(guest, work, report['native']['receipts']['binary'],
                                             checker_hash, native_program=program_hash)
                report['lab_proxy'] = result
                if not result['admitted']:
                    raise RuntimeError('lab proxy composition failed; partial receipts retained')
                if stock_caddy:
                    controls = {'engine': binary_hash, 'checker': checker_hash,
                                'program': report['stock_caddy']['host_cross_program_sha256'], 'uid': '32767'}
                    if result['native_program'] or any(result['receipts'][k] != v for k, v in controls.items()):
                        raise ValueError('stock Caddy companion control mismatch')
                if stock_companion:
                    identities = {'engine': 'binary', 'checker': 'checker', 'program': 'program', 'uid': 'uid'}
                    if not result['native_program'] or any(
                            result['receipts'][k] != built[v] for k, v in identities.items()):
                        raise ValueError('stock companion execution mismatch')
                    guest.require('set -eu; ' + installed_hash_checks(built))
                    report['stock_engine']['companion_post_verified'] = True
        if args.lab_tls:
            with progress.stage('lab_tls'):
                report['lab_tls'] = LAB_TLS.guest_run(guest, work, report['native']['receipts']['binary'], checker_hash, report['native']['build_receipts']['program'])
                if not report['lab_tls']['admitted']:
                    raise RuntimeError('TLS passthrough admission failed; partial receipts retained')
        if args.sender_containment:
            with progress.stage('sender_containment'):
                report['sender_containment'] = SENDER.guest_run(guest, work, report['native']['receipts']['binary'], checker_hash, report['native']['build_receipts']['program'], report['sender_preparation'])
                if not report['sender_containment']['admitted']:
                    raise RuntimeError('sender containment admission failed; partial receipts retained')
        if args.client_identity:
            with progress.stage('client_identity_component'):
                print('Running explicit client identity component and CLI/PF controls...', flush=True)
                report['client_identity_component'] = CLIENT_IDENTITY.guest_run(guest, work, report['native']['receipts']['binary'], report['native']['build_receipts']['program'])
                if not report['client_identity_component']['admitted']:
                    raise RuntimeError('client identity component admission failed; partial receipts retained')
            with progress.stage('client_identity_pf'):
                report['client_identity_pf'] = SENDER.guest_run(guest, work, report['native']['receipts']['binary'], checker_hash, report['native']['build_receipts']['program'], report['sender_preparation'], client_identity=True)
                if not report['client_identity_pf']['admitted']:
                    raise RuntimeError('client identity CLI/PF admission failed; partial receipts retained')
        if args.backend_isolation:
            with progress.stage('backend_isolation'):
                print('Running foreign-user backend isolation and inspected CLI controls...', flush=True)
                report['backend_isolation'] = BACKEND_ISOLATION.guest_run(guest, work, report['native']['receipts']['binary'], checker_hash, report['native']['build_receipts']['program'], report['backend_preparation'])
                if not report['backend_isolation']['admitted']:
                    raise RuntimeError('backend isolation admission failed; partial receipts retained')
        if args.request_wire:
            with progress.stage('request_wire'):
                print('Running actual CLI direct/stock-relayd TLS wire policy...', flush=True)
                report['request_wire'] = REQUEST_WIRE.guest_run(guest, work, report['native']['receipts']['binary'], checker_hash, report['native']['build_receipts']['program'])
                if not report['request_wire']['admitted']:
                    raise RuntimeError('request wire admission failed; partial receipts retained')
        if args.relayd_body:
            with progress.stage('relayd_body'):
                report['relayd_body'] = BODY.guest_run(guest, work, report['native']['receipts']['binary'])
                if not report['relayd_body']['admitted']:
                    raise RuntimeError('relayd body comparison failed; partial receipts retained')
        if args.relayd_traffic:
            with progress.stage('relayd_traffic'):
                print('Running guest-loopback stock relayd / Coraza traffic comparison...', flush=True)
                report['relayd_traffic'] = relayd_traffic_guest(guest, work, report['native']['receipts']['binary'],
                                                               report['relayd_config']['receipts']['binary'])
        if args.connector_source_build:
            with progress.stage('connector_native_build'):
                print('Offline unprivileged native connector compilation started.', flush=True)
                report['connector_native_build'] = connector_build_guest(guest, work, connector_inputs, official=stock_connector)
        if args.connector_comparison:
            with progress.stage('connector_comparison'):
                print('Running pinned connector request/response/rule-reuse comparison...', flush=True)
                report['connector_comparison'] = CONNECTOR.guest_run(guest, work, native_binary=report.get('connector_native_build', {}).get('receipts', {}).get('binary'), require_native=args.connector_source_build)
                if args.connector_source_build:
                    comparison = report['connector_comparison']
                    build = report['connector_native_build']
                    if (not build['installed_verified'] or not comparison['native_binary']
                            or not comparison['admitted']
                            or any(comparison['receipts'][key] != build['receipts'][key] for key in ('uid', 'binary'))):
                        raise ValueError('native connector build/execution identity mismatch')
        if args.configured_caddy:
            with progress.stage('configured_caddy'):
                comparison = report['connector_comparison']
                configured = CONFIGURED.guest_run(guest, work, comparison['receipts']['binary'],
                                                  comparison['native_binary'])
                report['configured_caddy'] = configured
                if stock_caddy and (not configured['admitted'] or not configured['native_binary']
                                    or any(configured['receipts'][key] != comparison['receipts'][key]
                                           for key in ('uid', 'binary'))):
                    raise ValueError('stock configured Caddy execution mismatch')
        if args.matched_resources:
            with progress.stage('matched_resources'):
                result = MATCHED.guest_run(guest, work, report['lab_proxy'], configured['receipts']['binary'])
                report['matched_resources'] = result
                if not result['admitted']:
                    raise ValueError('matched comparison not admitted')
        if args.protocol_comparison:
            with progress.stage('protocol_comparison'):
                prepared = SENDER.prepare_guest(guest, work)
                report['protocol_preparation'] = prepared
                result = PROTOCOL.guest_run(guest, work, report['lab_proxy'], configured['receipts']['binary'],
                                            prepared, SENDER, identity=args.stock_identity)
                report['protocol_comparison'] = result
                if not result['admitted']:
                    raise ValueError('protocol comparison not admitted')
        with progress.stage('subset_gate'):
            if stock_case == 'test':
                stock_abort(report, 'test')
            if stock_case:
                raise RuntimeError('stock failure checkpoint missed')
            if args.inject_failure == 'test':
                raise RuntimeError('injected test-stage failure')
            report['native_subset_passed'] = True
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = str(error)
        report['error_class'] = PROGRESS.error_class(error)
    finally:
        report['teardown'] = CLEANUP.stop_supervisor(supervisor, work, duration)
        CLEANUP.integrity(report, image, baseline['image_sha256'], source, ROOT, digest, git)
        report['passed'] = bool(not stock_case and report.get('native_subset_passed') and 'error' not in report
                                and 'cleanup_error' not in report
                                and report.get('teardown', {}).get('teardown_verified')
                                and report['baseline_unchanged'] and report['source_unchanged']
                                and report['head_unchanged'] and report['worktree_clean'])
        report['finished'] = datetime.now(timezone.utc).isoformat()
        try:
            progress.finish(report['passed'], report.get('teardown', {}).get('teardown_verified') is True)
            report['progress'] = {**progress.summary(), 'sha256': digest(work / 'progress.json')}
        except (OSError, ValueError):
            # Cleanup above is independent of checkpoint storage availability.
            report['passed'] = False
            report['progress_error'] = 'checkpoint-finalization-failed'
        report_hash = None
        try:
            PROGRESS.atomic_json(work / 'report.json', report)
            report_hash = digest(work / 'report.json')
        except (OSError, ValueError):
            report['passed'] = False
            report['report_error'] = 'report-publication-failed'
        print(json.dumps({'run_id': work.name, 'passed': report['passed'],
                          'commit': report['commit'], 'tree': report['tree'],
                          'error_class': report.get('error_class', 'none'),
                          'teardown_verified': report.get('teardown', {}).get('teardown_verified') is True,
                          'progress': report.get('progress'),
                          'progress_error': report.get('progress_error'),
                          'report_error': report.get('report_error'),
                          'report_sha256': report_hash}, indent=2), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(run())
