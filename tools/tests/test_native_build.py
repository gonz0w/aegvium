# SPDX-License-Identifier: BSD-3-Clause
import hashlib
import gzip
import importlib.util
import io
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUILD = load('native-build')
LAB = load('native-engine')


class NativeBuildTests(unittest.TestCase):
    def test_source_exports_ignore_stage_and_host_metadata(self):
        contents = {'go.mod': b'owned build fixture\n', 'empty': b'',
                    'vendor/' + 'long-directory/' * 9 + 'data': bytes(range(256))}
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            exports = []
            for index in range(2):
                stage = work / f'stage-{index}'
                stage.mkdir()
                names = list(contents) if index == 0 else list(reversed(contents))
                manifest = {}
                before = {}
                for name in names:
                    source = stage / name
                    source.parent.mkdir(parents=True, exist_ok=True)
                    source.write_bytes(contents[name])
                    source.chmod(0o400 if index == 0 else 0o600)
                    os.utime(source, (100 + index, 200 + index))
                    manifest[name] = hashlib.sha256(contents[name]).hexdigest()
                    before[name] = (source.stat().st_mode, source.stat().st_mtime_ns)
                bundle = work / ('engine-source.tar.gz' if index == 0 else 'connector-source.tar.gz')
                BUILD.write_source_bundle(stage, bundle, manifest)
                BUILD.verify_source_bundle(bundle, manifest)
                self.assertEqual(bundle.stat().st_mode & 0o777, 0o600)
                for name in contents:
                    source = stage / name
                    self.assertEqual(source.read_bytes(), contents[name])
                    self.assertEqual((source.stat().st_mode, source.stat().st_mtime_ns), before[name])
                data = bundle.read_bytes()
                # MTIME is zero and FNAME is absent; stage/output names cannot leak.
                self.assertEqual(data[4:8], b'\0' * 4)
                self.assertEqual(data[3] & 8, 0)
                with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data))) as archive:
                    members = archive.getmembers()
                    self.assertEqual([m.name for m in members], ['src/' + n for n in sorted(contents)])
                    for member in members:
                        self.assertTrue(member.isfile())
                        self.assertEqual((member.mode, member.mtime, member.uid, member.gid,
                                          member.uname, member.gname), (0o444, 0, 0, 0, '', ''))
                exports.append(data)
            self.assertEqual(exports[0], exports[1])
            self.assertEqual(list(work.glob('.source-export-*')), [])

    def test_source_export_content_changes_change_identity(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            stage = work / 'stage'; stage.mkdir()
            source = stage / 'go.mod'
            bundle = work / 'source.tar.gz'
            hashes = []
            for data in (b'first ordinary fixture', b'second ordinary fixture'):
                source.write_bytes(data)
                manifest = {'go.mod': hashlib.sha256(data).hexdigest()}
                BUILD.write_source_bundle(stage, bundle, manifest)
                BUILD.verify_source_bundle(bundle, manifest)
                hashes.append(BUILD.digest(bundle))
            self.assertNotEqual(*hashes)

    def test_source_export_failure_preserves_previous_output(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            stage = work / 'stage'; stage.mkdir()
            (stage / 'go.mod').write_bytes(b'fixture')
            manifest = {'go.mod': hashlib.sha256(b'fixture').hexdigest()}
            bundle = work / 'source.tar.gz'
            for existing in (False, True):
                for phase in ('write', 'interrupted', 'verify', 'publish'):
                    with self.subTest(existing=existing, phase=phase):
                        bundle.unlink(missing_ok=True)
                        if existing:
                            BUILD.write_source_bundle(stage, bundle, manifest)
                            previous = bundle.read_bytes()
                        if phase in ('write', 'interrupted'):
                            failure = OSError if phase == 'write' else KeyboardInterrupt
                            operation = patch.object(tarfile.TarFile, 'addfile', side_effect=failure('owned failure'))
                        elif phase == 'verify':
                            # Real manifest mismatch, after all archive bytes were written.
                            failure = ValueError
                            operation = patch.dict(manifest, {'go.mod': '0' * 64})
                        else:
                            failure = OSError
                            operation = patch.object(BUILD.os, 'replace', side_effect=OSError('owned failure'))
                        with operation, self.assertRaises(failure):
                            BUILD.write_source_bundle(stage, bundle, manifest)
                        self.assertEqual(bundle.exists(), existing)
                        if existing:
                            self.assertEqual(bundle.read_bytes(), previous)
                        self.assertEqual(list(work.glob('.source-export-*')), [])

    def test_compiler_corruption_size_and_symlink_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder).resolve()
            asset = cache / 'go-openbsd-amd64.tar.gz'
            original = b'compiler fixture'
            pin = {'size': len(original), 'sha256': hashlib.sha256(original).hexdigest()}
            asset.write_bytes(original)
            with patch.object(BUILD, 'CACHE', cache), patch.object(BUILD, 'compiler_pin', return_value=pin):
                BUILD.compiler()
                asset.write_bytes(b'x' * len(original))
                with self.assertRaises(ValueError): BUILD.compiler()
                asset.write_bytes(b'x')
                with self.assertRaises(ValueError): BUILD.compiler()
                asset.unlink()
                (cache / 'target').write_bytes(original)
                asset.symlink_to(cache / 'target')
                with self.assertRaises(ValueError): BUILD.compiler()

    def test_native_build_receipts_fail_closed(self):
        valid = '\n'.join(('BUILD\tuid\t32767', 'BUILD\tcompiler\t' + 'a' * 64,
                           'BUILD\tsource\t' + 'b' * 64, 'BUILD\tbinary\t' + 'c' * 64, 'BUILD\tchecker\t' + 'e' * 64))
        self.assertEqual(LAB.parse_build(valid, 'b' * 64)['uid'], '32767')
        for text in (valid.replace('32767', '0'), valid + '\nBUILD\tuid\t32767',
                     valid.replace('c' * 64, 'oops'), valid.replace('binary', 'unknown'),
                     valid.replace('b' * 64, 'd' * 64), valid.replace('e' * 64, 'oops'),
                     valid.replace('BUILD\tchecker\t' + 'e' * 64, ''), valid + '\nBUILD\tchecker\t' + 'e' * 64):
            with self.assertRaises(ValueError): LAB.parse_build(text, 'b' * 64)

    def test_transfer_or_compile_failure_never_reaches_test(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            asset = work / 'asset'
            asset.write_bytes(b'fixture')
            inputs = {'compiler': asset, 'source': asset,
                      'compiler_sha256': 'a' * 64, 'source_sha256': 'b' * 64, 'compiler_executable_sha256': 'a'*64}
            for codes in ((1,), (0, 0, 1)):
                class Guest:
                    def __init__(self): self.codes = iter(codes); self.commands = []
                    def require(self, command): self.commands.append(command)
                    def call(self, command, **kwargs):
                        self.commands.append(command)
                        return subprocess.CompletedProcess([], next(self.codes))
                guest = Guest()
                with self.assertRaises(RuntimeError): LAB.source_build_guest(guest, work, inputs)
                self.assertFalse(any('/var/aegvium-lab' in command for command in guest.commands))

    def test_reviewed_tls_build_budget_preserves_failure_boundary(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve(); asset = work / 'asset'; asset.write_bytes(b'fixture')
            inputs = {'compiler': asset, 'source': asset, 'compiler_sha256': 'a'*64, 'source_sha256': 'b'*64, 'compiler_executable_sha256': 'a'*64}
            class Guest:
                def __init__(self): self.calls = []; self.commands = []
                def require(self, command): self.commands.append(command)
                def call(self, command, **kwargs):
                    self.calls.append(kwargs['seconds'])
                    return subprocess.CompletedProcess([], 1 if len(self.calls)==3 else 0)
            guest = Guest()
            with self.assertRaises(RuntimeError): LAB.source_build_guest(guest, work, inputs, program=True, build_seconds=2400)
            self.assertEqual(guest.calls, [180, 180, 2400])
            self.assertFalse(any('cp /var/aegvium-build/output' in x for x in guest.commands))
            for bad in (0, True, 3600):
                with self.assertRaises(ValueError): LAB.source_build_guest(guest, work, inputs, build_seconds=bad)

    def test_sender_patch_budget_never_accepts_partial_install_or_skips_reboot(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            class Guest:
                def __init__(self): self.seconds = []; self.commands = []
                def call(self, command, **kwargs):
                    self.commands.append(command); self.seconds.append(kwargs['seconds'])
                    if 'output' in kwargs: kwargs['output'].write(b'PATCH\tsignature\tVERIFIED\n')
                    return subprocess.CompletedProcess([], 0)
                def require(self, command): self.commands.append(command); raise AssertionError('reboot before complete patch admission')
            for budget in (600, 1200):
                guest = Guest()
                with patch.object(LAB.PATCHES, 'verify', return_value=work), patch.object(LAB.PATCHES, 'expected_files', return_value=[]):
                    with self.assertRaises(RuntimeError): LAB.patch_guest(guest, work, patch_seconds=budget)
                self.assertEqual(guest.seconds, [180, budget])
                self.assertFalse(any('reboot' in x for x in guest.commands))
            for bad in (0, True, 3600):
                with self.assertRaises(ValueError): LAB.patch_guest(Guest(), work, patch_seconds=bad)

    def test_stock_engine_capacity_time_and_native_identity(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            asset = work / 'asset'
            asset.write_bytes(b'fixture')
            sha = LAB.digest(asset)
            inputs = dict(compiler=asset, source=asset, compiler_sha256=sha, source_sha256=sha,
                          compiler_executable_sha256='a'*64)
            valid = '\n'.join(('BUILD\tuid\t32767', 'BUILD\tcompiler\t'+'a'*64,
                               'BUILD\tsource\t'+sha, 'BUILD\tbinary\t'+'b'*64, 'BUILD\tchecker\t'+'c'*64))
            capacity = LAB.LIFECYCLE.STOCK_MIN_KIB
            with patch.object(LAB.LIFECYCLE, 'stock_capacity', return_value=capacity) as probe:
                for key in capacity:
                    probe.return_value = {**capacity, key: capacity[key]-1}
                    guest = Mock()
                    with self.assertRaises(ValueError):
                        LAB.source_build_guest(guest, work, inputs, stock={})
                    self.assertFalse(guest.mock_calls)
                probe.return_value = capacity
                for key in ('compiler_sha256', 'source_sha256'):
                    guest = Mock()
                    with self.assertRaises(ValueError):
                        LAB.source_build_guest(guest, work, {**inputs, key: 'd'*64}, stock={})
                    self.assertFalse(guest.mock_calls)
                for fault in ('transfer', 'time', 'build', 'compiler', 'uid', 'checker', 'install', 'repeat', 'count', 'identity', 'post', None):
                    with self.subTest(fault=fault):
                        guest = Mock()
                        guest.remaining.return_value = 1439 if fault == 'time' else 1440
                        def command(cmd, **kw):
                            phase = 'transfer'
                            if 'output' in kw:
                                phase = 'build' if kw['seconds'] == 1200 else 'repeat'
                                if phase == 'build':
                                    script = kw['data']
                                    self.assertIn(b'/home/aegvium-build/output/readycheck', script)
                                    self.assertIn(b'a'*64, script)
                                    self.assertNotIn(b'BUILD_DIRECTORY', script)
                                    text = {'compiler': valid.replace('a'*64, 'd'*64),
                                            'uid': valid.replace('32767', '89'),
                                            'checker': valid.rsplit('\n', 1)[0]}.get(fault, valid)
                                    kw['output'].write(text.encode())
                            return subprocess.CompletedProcess([], int(phase == fault))
                        guest.call.side_effect = command
                        if fault == 'install':
                            guest.require.side_effect = [None, RuntimeError()]
                        if fault == 'post':
                            guest.require.side_effect = [None, None, RuntimeError()]
                        stock = {}
                        with patch.object(LAB, 'parse_native', return_value={
                                'receipts': {'uid': '32767', 'binary': ('d' if fault == 'identity' else 'b')*64},
                                'case_count': 162 if fault == 'count' else 163}) as parse:
                            if fault:
                                with self.assertRaises((ValueError, RuntimeError, TimeoutError)):
                                    LAB.source_build_guest(guest, work, inputs, stock=stock)
                                if fault not in ('count', 'identity', 'post'):
                                    parse.assert_not_called()
                                self.assertFalse(stock.get('post_verified'))
                            else:
                                LAB.source_build_guest(guest, work, inputs, stock=stock)
                                self.assertTrue(parse.call_args.kwargs['official'])
                                self.assertTrue(stock['installed_verified'] and stock['post_verified'])
                                self.assertEqual(stock['available_kib'], capacity)
                                for call in guest.require.call_args_list[-2:]:
                                    for digest in ('b'*64, 'c'*64):
                                        self.assertIn(digest, call.args[0])
                                self.assertIn('cp /home/aegvium-build/output/readycheck',
                                              guest.require.call_args_list[-2].args[0])

    def test_stock_companion_reserves_two_repeats_and_checks_cli_install(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            asset = work / 'asset'
            asset.write_bytes(b'fixture')
            sha = LAB.digest(asset)
            inputs = dict(compiler=asset, source=asset, compiler_sha256=sha,
                          source_sha256=sha, compiler_executable_sha256='a'*64)
            capacity = {'home': 1792*1024, 'var': 192*1024}
            for fault in ('home', 'var', 'time', 'missing', 'install', 'post', None):
                with self.subTest(fault=fault):
                    available = dict(capacity)
                    if fault in available:
                        available[fault] -= 1
                    guest = Mock()
                    guest.remaining.return_value = 1619 if fault == 'time' else 1620
                    def call(cmd, **kw):
                        if 'output' in kw and kw['seconds'] == 1200:
                            self.assertIn(b'AEGVIUM_BUILD_PROGRAM=1', kw['data'])
                            self.assertIn(b'/home/aegvium-build/output/labproxy', kw['data'])
                            values = dict(uid='32767', compiler='a'*64, source=sha,
                                          binary='b'*64, checker='c'*64)
                            if fault != 'missing':
                                values['program'] = 'd'*64
                            for name, value in values.items():
                                kw['output'].write(f'BUILD\t{name}\t{value}\n'.encode())
                        return subprocess.CompletedProcess([], 0)
                    guest.call.side_effect = call
                    if fault in ('install', 'post'):
                        guest.require.side_effect = [None]*(1 if fault == 'install' else 2) + [RuntimeError()]
                    stock = {}
                    native = {'case_count': 163, 'receipts': {'uid': '32767', 'binary': 'b'*64}}
                    with patch.object(LAB.LIFECYCLE, 'stock_capacity', return_value=available), \
                            patch.object(LAB, 'parse_native', return_value=native) as parse:
                        if fault:
                            with self.assertRaises((ValueError, TimeoutError, RuntimeError)):
                                LAB.source_build_guest(guest, work, inputs, program=True, stock=stock)
                            self.assertFalse(stock.get('post_verified'))
                            if fault != 'post':
                                parse.assert_not_called()
                            if fault in capacity:
                                guest.call.assert_not_called()
                            if fault == 'time':
                                self.assertEqual(guest.call.call_count, 2)
                            continue
                        LAB.source_build_guest(guest, work, inputs, program=True, stock=stock)
                        self.assertEqual(stock['required_remaining_seconds'], 1620)
                        self.assertTrue(stock['installed_verified'] and stock['post_verified'])
                        install, check = [c.args[0] for c in guest.require.call_args_list[-2:]]
                        self.assertIn('cp /home/aegvium-build/output/labproxy /var/aegvium-lab-proxy', install)
                        self.assertIn('chown root:wheel', install)
                        for command in (install, check):
                            for value in ('b'*64, 'c'*64, 'd'*64):
                                self.assertIn(value, command)

    def test_native_checker_install_uses_build_receipt_and_rejects_legacy_output(self):
        valid = '\n'.join(('BUILD\tuid\t32767', 'BUILD\tcompiler\t' + 'a'*64,
                           'BUILD\tsource\t' + 'b'*64, 'BUILD\tbinary\t' + 'c'*64,
                           'BUILD\tchecker\t' + 'e'*64))
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            asset = work / 'asset'; asset.write_bytes(b'fixture')
            inputs = {'compiler': asset, 'source': asset, 'compiler_sha256': 'a'*64, 'source_sha256': 'b'*64, 'compiler_executable_sha256': 'a'*64}
            for complete in (True, False):
                class Guest:
                    def __init__(self): self.commands = []; self.count = 0
                    def require(self, command): self.commands.append(command)
                    def call(self, command, **kwargs):
                        self.commands.append(command); self.count += 1
                        if self.count == 3:
                            kwargs['output'].write((valid if complete else valid.rsplit('\n', 1)[0]).encode())
                        return subprocess.CompletedProcess([], 0)
                guest = Guest()
                with patch.object(LAB, 'parse_native', return_value={'receipts': {'binary': 'c'*64, 'uid': '32767'}}):
                    if complete:
                        result = LAB.source_build_guest(guest, work, inputs)
                        self.assertEqual(result['build_receipts']['checker'], 'e'*64)
                        install = next(c for c in guest.commands if 'cp /var/aegvium-build/output/readycheck' in c)
                        self.assertIn('sha256 -q /var/aegvium-lab-readycheck', install)
                        self.assertIn('e'*64, install)
                        self.assertEqual(guest.count, 4)
                        with patch.object(LAB, 'parse_native', return_value={'receipts': {'binary': 'c'*64, 'uid': '89'}}):
                            with self.assertRaisesRegex(ValueError, 'UID mismatch'):
                                LAB.source_build_guest(Guest(), work, inputs)
                    else:
                        with self.assertRaises(ValueError): LAB.source_build_guest(guest, work, inputs)
                        self.assertFalse(any('cp /var/aegvium-build/output/readycheck' in c for c in guest.commands))

    def test_fetch_preserves_unowned_staging_file(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder).resolve()
            stage = cache / 'go.download'
            stage.write_bytes(b'owned elsewhere')
            with patch.object(BUILD, 'CACHE', cache), self.assertRaises(FileExistsError):
                BUILD.fetch()
            self.assertEqual(stage.read_bytes(), b'owned elsewhere')

    def test_native_program_receipt_and_install_required_without_fallback(self):
        valid='\n'.join(('BUILD\tuid\t32767','BUILD\tcompiler\t'+'a'*64,'BUILD\tsource\t'+'b'*64,'BUILD\tbinary\t'+'c'*64,'BUILD\tchecker\t'+'e'*64,'BUILD\tprogram\t'+'f'*64))
        self.assertEqual(LAB.parse_build(valid,'b'*64,program=True)['program'],'f'*64)
        for bad in (valid.rsplit('\n',1)[0],valid.replace('f'*64,'oops'),valid+'\nBUILD\tprogram\t'+'f'*64):
            with self.assertRaises(ValueError):LAB.parse_build(bad,'b'*64,program=True)
        with tempfile.TemporaryDirectory() as folder:
            work=Path(folder).resolve();asset=work/'asset';asset.write_bytes(b'fixture')
            inputs={'compiler':asset,'source':asset,'compiler_sha256':'a'*64,'source_sha256':'b'*64,'compiler_executable_sha256':'a'*64}
            class Guest:
                def __init__(self):self.commands=[];self.count=0
                def require(self,command):self.commands.append(command)
                def call(self,command,**kwargs):
                    self.commands.append(command);self.count+=1
                    if self.count==3:kwargs['output'].write(valid.encode())
                    return subprocess.CompletedProcess([],0)
            guest=Guest()
            with patch.object(LAB,'parse_native',return_value={'receipts':{'binary':'c'*64,'uid':'32767'}}):result=LAB.source_build_guest(guest,work,inputs,program=True)
            self.assertEqual(result['build_receipts']['program'],'f'*64)
            install=next(c for c in guest.commands if 'cp /var/aegvium-build/output/labproxy' in c)
            self.assertIn('sha256 -q /var/aegvium-lab-proxy',install);self.assertIn('f'*64,install)

    def test_connector_receipts_bind_source_compiler_target_and_identity(self):
        valid = '\n'.join(('CBUILD\tos\tOpenBSD 7.9 amd64', 'CBUILD\tversion\tgo1.27.5',
                           'CBUILD\tcompiler\t'+'a'*64, 'CBUILD\tsource\t'+'b'*64,
                           'CBUILD\tuid\t32767', 'CBUILD\tbinary\t'+'c'*64))
        self.assertEqual(LAB.parse_connector_build(valid, 'b'*64, 'a'*64)['binary'], 'c'*64)
        for bad in (valid.replace('32767','0'),valid.replace('32767','88'),valid.replace('amd64','arm64'),
                    valid.replace('go1.27.5','go1.27.0'),valid.replace('a'*64,'d'*64),valid.replace('b'*64,'d'*64),
                    valid.replace('c'*64,'oops'),valid.rsplit('\n',1)[0],valid+'\nCBUILD\tuid\t32767'):
            with self.assertRaises(ValueError):LAB.parse_connector_build(bad,'b'*64,'a'*64)

    def test_connector_transfer_compile_and_missing_output_fail_before_install(self):
        with tempfile.TemporaryDirectory() as folder:
            work=Path(folder).resolve();asset=work/'asset';asset.write_bytes(b'fixture')
            inputs={'compiler':asset,'source':asset,'compiler_sha256':'a'*64,'source_sha256':'b'*64,'compiler_executable_sha256':'a'*64}
            for codes in ((1,), (0,0,1), (0,0,0)):
                class Guest:
                    def __init__(self):self.commands=[];self.codes=iter(codes)
                    def require(self,c,**kw):self.commands.append(c)
                    def call(self,c,**kw):self.commands.append(c);return subprocess.CompletedProcess([],next(self.codes))
                guest=Guest()
                with self.assertRaises((ValueError,RuntimeError)):LAB.connector_build_guest(guest,work,inputs)
                self.assertFalse(any('cp /var/' in c for c in guest.commands))

    def test_stock_connector_gates_capacity_inputs_and_native_install(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder).resolve()
            asset = work/'asset'
            asset.write_bytes(b'fixture')
            digest = LAB.digest(asset)
            inputs = {'compiler': asset, 'source': asset, 'compiler_sha256': digest,
                      'source_sha256': digest, 'compiler_executable_sha256': 'a'*64}
            guest = Mock()
            for key in ('home', 'var'):
                available = LAB.CONNECTOR_MIN_KIB.copy()
                available[key] -= 1
                with patch.object(LAB.LIFECYCLE, 'stock_capacity', return_value=available):
                    with self.assertRaisesRegex(ValueError, 'capacity'):
                        LAB.connector_build_guest(guest, work, inputs, official=True)
            with patch.object(LAB.LIFECYCLE, 'stock_capacity', return_value=LAB.CONNECTOR_MIN_KIB.copy()):
                for field in ('source_sha256', 'compiler_sha256'):
                    with self.assertRaisesRegex(ValueError, 'input changed'):
                        LAB.connector_build_guest(guest, work, {**inputs, field: 'd'*64}, official=True)
                guest.require.assert_not_called()
                guest.call.assert_not_called()

                def respond(command, **kw):
                    if command == 'sh -s':
                        self.assertEqual(kw['seconds'], 3000)
                        self.assertIn(b'GOCACHE=/home/aegvium-connector-build/output/cache', kw['data'])
                        self.assertNotIn(b'/var/aegvium-connector-build', kw['data'])
                        self.assertNotIn(b'EXECUTABLE_SHA256', kw['data'])
                        fields = dict(os='OpenBSD 7.9 amd64', version='go1.27.5', compiler='a'*64,
                                      source=digest, uid='32767', binary='c'*64)
                        for name, value in fields.items():
                            kw['output'].write(f'CBUILD\t{name}\t{value}\n'.encode())
                    else:
                        self.assertIn('cat > /home/aegvium-connector-build/', command)
                    return subprocess.CompletedProcess([], 0)

                guest.call.side_effect = respond
                result = LAB.connector_build_guest(guest, work, inputs, official=True)
                self.assertEqual(result['available_kib'], LAB.CONNECTOR_MIN_KIB)
                self.assertTrue(result['installed_verified'])
                install = guest.require.call_args.args[0]
                self.assertIn('cp /home/aegvium-connector-build/output/compare.test', install)
                self.assertIn('chown root:wheel', install)
                self.assertIn('chmod 555', install)
                self.assertIn('c'*64, install)

    def test_connector_install_uses_only_admitted_native_output(self):
        valid='\n'.join(('CBUILD\tos\tOpenBSD 7.9 amd64','CBUILD\tversion\tgo1.27.5','CBUILD\tcompiler\t'+'a'*64,'CBUILD\tsource\t'+'b'*64,'CBUILD\tuid\t32767','CBUILD\tbinary\t'+'c'*64))
        with tempfile.TemporaryDirectory() as folder:
            work=Path(folder).resolve();asset=work/'asset';asset.write_bytes(b'fixture')
            inputs={'compiler':asset,'source':asset,'compiler_sha256':'a'*64,'source_sha256':'b'*64,'compiler_executable_sha256':'a'*64}
            class Guest:
                def __init__(self):self.commands=[];self.calls=0
                def require(self,c,**kw):self.commands.append(c)
                def call(self,c,**kw):
                    self.commands.append(c);self.calls+=1
                    if self.calls==3:kw['output'].write(valid.encode())
                    return subprocess.CompletedProcess([],0)
            guest=Guest();result=LAB.connector_build_guest(guest,work,inputs)
            self.assertTrue(result['installed_verified']);self.assertEqual(result['receipts']['binary'],'c'*64)
            self.assertIn('seconds',result)
            install=next(c for c in guest.commands if 'cp /var/' in c)
            self.assertIn('/var/aegvium-connector-build/output/compare.test',install)
            self.assertIn('sha256 -q /var/aegvium-connector/compare.test',install);self.assertIn('c'*64,install)

    def test_source_archive_manifest_rejects_changed_missing_duplicate_and_link_members(self):
        import io
        import tarfile
        with tempfile.TemporaryDirectory() as folder:
            bundle=Path(folder)/'source.tar.gz'
            manifest={'go.mod':hashlib.sha256(b'fixture').hexdigest()}
            for mode in ('valid','changed','missing','duplicate','symlink','outside'):
                with tarfile.open(bundle,'w:gz') as archive:
                    if mode!='missing':
                        item=tarfile.TarInfo('src/go.mod' if mode!='outside' else '../go.mod')
                        if mode=='symlink':item.type=tarfile.SYMTYPE;item.linkname='/tmp/other';archive.addfile(item)
                        else:
                            data=b'bad' if mode=='changed' else b'fixture';item.size=len(data);archive.addfile(item,io.BytesIO(data))
                            if mode=='duplicate':archive.addfile(item,io.BytesIO(data))
                if mode=='valid':BUILD.verify_source_bundle(bundle,manifest)
                else:
                    with self.subTest(mode=mode),self.assertRaises(ValueError):BUILD.verify_source_bundle(bundle,manifest)
