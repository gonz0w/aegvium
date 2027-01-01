# SPDX-License-Identifier: BSD-3-Clause
"""Prepare source and compiler for an offline disposable native build."""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_image', ROOT / 'tools/native-image.py')
IMAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(IMAGE)
CACHE = ROOT / '.tools/native-build'


def digest(path):
    with os.fdopen(IMAGE.regular_fd(path), 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def compiler_pin():
    return json.loads((ROOT / 'tools/research-pins.json').read_text())['go']['artifacts']['openbsd_amd64']


def compiler():
    path = CACHE / 'go-openbsd-amd64.tar.gz'
    pin = compiler_pin()
    if path.stat().st_size != pin['size'] or digest(path) != pin['sha256']:
        raise ValueError('native compiler archive mismatch')
    return path


def compiler_executable_hash(archive):
    with tarfile.open(archive, 'r:gz') as sdk:
        member = sdk.getmember('go/bin/go')
        if not member.isfile():
            raise ValueError('native compiler executable is not regular')
        with sdk.extractfile(member) as executable:
            return hashlib.file_digest(executable, 'sha256').hexdigest()


def fetch():
    os.umask(0o077)
    CACHE.mkdir(mode=0o700, exist_ok=True)
    if any(path.is_symlink() for path in (CACHE, *CACHE.parents)):
        raise ValueError('symlinked compiler cache refused')
    target = CACHE / 'go-openbsd-amd64.tar.gz'
    if target.is_symlink():
        raise ValueError('symlinked compiler asset refused')
    if target.exists():
        compiler()
        return
    pin = compiler_pin()
    temporary = CACHE / 'go.download'
    created = False
    try:
        with temporary.open('xb') as output:
            created = True
            with urllib.request.urlopen(pin['url'], timeout=60) as response:
                count = 0
                while block := response.read(1024 * 1024):
                    count += len(block)
                    if count > pin['size']:
                        raise ValueError('native compiler download exceeds pin size')
                    output.write(block)
        if count != pin['size'] or digest(temporary) != pin['sha256']:
            raise ValueError('native compiler download mismatch')
        temporary.rename(target)
        compiler()
    finally:
        if created:
            temporary.unlink(missing_ok=True)


def package(work):
    archive = compiler()
    env = {**os.environ, 'GOPROXY': 'off', 'GOSUMDB': 'off', 'GOTOOLCHAIN': 'local'}
    module = ROOT / 'research/coraza'
    subprocess.run([str(ROOT / 'tools/run-research-go.sh'), 'mod', 'verify'],
                   cwd=module, env=env, check=True, timeout=120)
    with tempfile.TemporaryDirectory(prefix='build-source-', dir=work) as temporary:
        stage = Path(temporary)
        names = ('go.mod', 'go.sum', 'engine_test.go', 'body_admission_test.go', 'body_http_test.go', 'relayd_body_test.go', 'lab_proxy.go', 'lab_file.go', 'lab_file_test.go', 'lab_shutdown.go', 'lab_shutdown_test.go', 'lab_supervision.go', 'lab_supervision_test.go', 'lab_body_transport.go', 'lab_body_transport_test.go', 'lab_client_identity.go', 'lab_client_identity_test.go', 'lab_frontend_tls.go', 'lab_frontend_tls_test.go', 'lab_sender_test.go', 'lab_backend_test.go', 'lab_request_wire_test.go', 'lab_transport_trace_test.go', 'lab_admission.go', 'lab_admission_test.go', 'lab_reload.go', 'lab_reload_test.go', 'lab_config.go', 'lab_config_test.go', 'lab_proxy_test.go', 'lab_path_test.go', 'lab_load_test.go', 'cmd/labproxy/main.go', 'cmd/labproxy/control.go', 'cmd/labproxy/control_test.go', 'crs_test.go', 'crs_corpus_test.go', 'crs-inputs.json', 'relayd_test.go', 'proxy_v1.go', 'proxy_v1_test.go', 'proxy_conn.go', 'proxy_conn_test.go', 'proxy_listener.go', 'proxy_listener_test.go', 'proxy_ready.go', 'proxy_ready_test.go', 'ready_probe.go', 'ready_probe_test.go', 'ready_checker_tcp_test.go', 'internal/readyprobe/probe.go', 'cmd/readycheck/main.go', 'cmd/readycheck/main_test.go', 'cmd/signalobserve/main.go', 'cmd/signalobserve/main_test.go', 'wiring_fixture_test.go', 'wiring_host_test.go', 'wiring_control_test.go', 'wiring_control_host_test.go', 'wiring_fault_host_test.go', 'wiring_generation_host_test.go')
        for name in names:
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            IMAGE.copy_verified(module / name, stage / name, digest(module / name))
            # Go vendor can update go.mod; stage is independent, source stays untouched.
            (stage / name).chmod(0o600)
        subprocess.run([str(ROOT / 'tools/run-research-go.sh'), 'mod', 'vendor'],
                       cwd=stage, env=env, check=True, timeout=120)
        if any(digest(stage / name) != digest(module / name) for name in names):
            raise ValueError('vendoring changed admitted source inputs')
        files = sorted(path for path in stage.rglob('*') if not path.is_dir())
        hashes = {str(path.relative_to(stage)): digest(path) for path in files}
        bundle = work / 'engine-source.tar.gz'
        write_source_bundle(stage, bundle, hashes)
        return {'compiler': archive, 'source': bundle,
                'compiler_sha256': digest(archive), 'source_sha256': digest(bundle),
                'compiler_executable_sha256': compiler_executable_hash(archive),
                'source_files': hashes}


def write_source_bundle(stage, bundle, manifest):
    """Publish a verified, metadata-independent export of the private stage.

    Fixed tar/gzip metadata makes identical names/bytes reproducible within the
    same Python/zlib toolchain. Keep the previous bundle until verification passes.
    """
    fd, name = tempfile.mkstemp(prefix='.source-export-', dir=bundle.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'wb') as raw:
            # No output filename or wall clock in the gzip header.
            with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0,
                               compresslevel=9) as compressed:
                with tarfile.open(fileobj=compressed, mode='w|', format=tarfile.PAX_FORMAT) as output:
                    for relative in sorted(manifest):
                        with os.fdopen(IMAGE.regular_fd(stage / relative), 'rb') as stream:
                            item = tarfile.TarInfo('src/' + relative)
                            item.size = os.fstat(stream.fileno()).st_size
                            item.mode = 0o444
                            item.mtime = item.uid = item.gid = 0
                            item.uname = item.gname = ''
                            output.addfile(item, stream)
            raw.flush()
            os.fsync(raw.fileno())
        verify_source_bundle(temporary, manifest)
        os.replace(temporary, bundle)
    finally:
        temporary.unlink(missing_ok=True)


def verify_source_bundle(bundle, manifest):
    """Bind the exported regular-file inventory to actual archive member bytes."""
    seen = set()
    with tarfile.open(bundle, 'r:gz') as archive:
        for item in archive:
            if not item.isfile() or not item.name.startswith('src/'):
                raise ValueError('nonregular/out-of-root source archive member')
            name = item.name[4:]
            if name in seen or name not in manifest:
                raise ValueError('unknown/duplicate source archive member')
            with archive.extractfile(item) as stream:
                if hashlib.file_digest(stream, 'sha256').hexdigest() != manifest[name]:
                    raise ValueError('source archive manifest hash mismatch')
            seen.add(name)
    if seen != set(manifest):
        raise ValueError('source archive missing manifest members')


def connector_package(work):
    """Independent private connector source/vendor/notice export; no engine graph change."""
    archive = compiler()
    spec = importlib.util.spec_from_file_location('connector_comparison', ROOT / 'tools/connector-comparison.py')
    connector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(connector)
    loaded = connector.verify_graph()
    compiler_executable_digest = compiler_executable_hash(archive)
    reviewed = json.loads((ROOT / 'research/coraza/connector-dependencies.json').read_text())
    env = {**os.environ, 'GOPROXY': 'off', 'GOSUMDB': 'off', 'GOTOOLCHAIN': 'local',
           'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
    module = ROOT / 'research/connector'
    names = ('go.mod', 'go.sum', 'comparison.go', 'comparison_test.go', 'wire-expectations.json', 'server.go', 'server_test.go', 'matched_test.go', 'protocol_test.go', 'server-expectations.json')
    with tempfile.TemporaryDirectory(prefix='connector-source-', dir=work) as temporary:
        stage = Path(temporary)
        for name in names:
            IMAGE.copy_verified(module / name, stage / name, digest(module / name))
            (stage / name).chmod(0o600)
        subprocess.run([str(ROOT / 'tools/run-research-go.sh'), 'mod', 'vendor'],
                       cwd=stage, env=env, check=True, timeout=180)
        if any(digest(stage / name) != digest(module / name) for name in names):
            raise ValueError('connector vendoring changed admitted source')
        output = subprocess.check_output([str(ROOT / 'tools/run-research-go.sh'), 'list', '-mod=vendor', '-test', '-deps', '-json', '.'],
                                         cwd=stage, env=env, text=True, timeout=120)
        graph = {p['Module']['Path']: p['Module']['Version'] for p in connector.objects(output)
                 if p.get('Module') and not p['Module'].get('Main')}
        if graph != {r['path']: r['version'] for r in reviewed['modules']}:
            raise ValueError('vendored target graph differs from reviewed connector')
        notices = {}
        for row in reviewed['modules']:
            key = hashlib.sha256((row['path'] + '@' + row['version']).encode()).hexdigest()
            notices[key] = {'module': row['path'], 'version': row['version'], 'files': row['legal_files']}
            for item in row['legal_files']:
                source = Path(loaded[row['path']]['Dir']) / item['path']
                target = stage / 'notices' / key / item['path']
                target.parent.mkdir(parents=True, exist_ok=True)
                IMAGE.copy_verified(source, target, item['sha256'])
        (stage / 'notices/index.json').write_text(json.dumps(notices, sort_keys=True) + '\n')
        files = sorted(path for path in stage.rglob('*') if not path.is_dir())
        hashes = {str(path.relative_to(stage)): digest(path) for path in files}
        bundle = work / 'connector-source.tar.gz'
        write_source_bundle(stage, bundle, hashes)
        return {'compiler': archive, 'source': bundle,
                'compiler_sha256': digest(archive), 'source_sha256': digest(bundle),
                'source_files': hashes, 'reviewed_target_modules': len(graph),
                'reviewed_notice_files': sum(len(r['legal_files']) for r in reviewed['modules']),
                'compiler_executable_sha256': compiler_executable_digest}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('fetch', 'verify'))
    args = parser.parse_args()
    if args.action == 'fetch':
        fetch()
    else:
        compiler()
    print('Pinned OpenBSD compiler archive verified; not yet guest build evidence.')
