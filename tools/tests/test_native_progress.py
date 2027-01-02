# SPDX-License-Identifier: BSD-3-Clause
"""Host-only checkpoint crashes/storage failures and mocked native orchestration."""
from contextlib import ExitStack, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import uuid

SPEC = importlib.util.spec_from_file_location('progress_engine', Path(__file__).resolve().parents[1] / 'native-engine.py')
ENGINE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ENGINE)
PROGRESS = ENGINE.PROGRESS


class ProgressTests(unittest.TestCase):
    def journal(self, path, stages=('first', 'second')):
        return PROGRESS.Journal(path, str(uuid.uuid4()), 'a'*40, 'b'*40, stages)

    def test_atomic_permissions_failure_and_previous_checkpoint(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'progress.json'
            journal = self.journal(path)
            original = path.read_bytes()
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with patch.object(PROGRESS.os, 'replace', side_effect=OSError('private marker')):
                with self.assertRaises(OSError), journal.stage('first'):
                    self.fail('work started despite checkpoint failure')
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(Path(folder).iterdir()), [path])
            self.assertEqual(journal.state['stages'][0]['error_class'], 'checkpoint')
            journal.finish(False, True)
            self.assertEqual(json.loads(path.read_text())['stages'][1]['state'], 'not-run')
            with self.assertRaises(ValueError):self.journal(path)

    def test_failed_interrupted_timeout_and_later_work_never_succeeds(self):
        errors = [RuntimeError('private marker'), KeyboardInterrupt('private marker'),
                  subprocess.TimeoutExpired(['private marker'], 2, output=b'private marker')]
        for error in errors:
            with self.subTest(kind=type(error).__name__), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / 'progress.json'
                journal = self.journal(path)
                with self.assertRaises(type(error)), journal.stage('first'):
                    raise error
                with self.assertRaises(ValueError), journal.stage('second'):
                    self.fail('work advanced after failure')
                with self.assertRaises(ValueError):journal.finish(True, True)
                journal.finish(False, True)
                result = json.loads(path.read_text())
                self.assertNotIn('private marker', path.read_text())
                self.assertTrue(result['teardown_verified'])
                self.assertEqual(result['stages'][1]['state'], 'not-run')
                self.assertEqual(result['stages'][0]['error_class'], PROGRESS.error_class(error))

    def test_phase_order_and_teardown_are_independent_acceptance_gates(self):
        with tempfile.TemporaryDirectory() as folder:
            journal = self.journal(Path(folder) / 'progress.json')
            with self.assertRaises(ValueError), journal.stage('second'):
                self.fail('out of order')
            for name in ('first', 'second'):
                with journal.stage(name):
                    running = json.loads(journal.path.read_text())
                    self.assertEqual(next(s for s in running['stages'] if s['name'] == name)['state'], 'running')
            with self.assertRaises(ValueError):journal.finish(True, False)
            journal.finish(False, False)
            self.assertEqual(journal.summary()['stage_counts']['completed'], 2)
            self.assertEqual(journal.summary()['result'], 'failed')
            with self.assertRaises(ValueError):journal.finish(True, True)

    def test_killed_controller_leaves_unfinished_running_checkpoint(self):
        with tempfile.TemporaryDirectory() as folder:
            path, ready = Path(folder) / 'progress.json', Path(folder) / 'ready'
            code = ('import importlib.util,sys; from pathlib import Path\n'
                    f's=importlib.util.spec_from_file_location("progress",{str(Path(PROGRESS.__file__))!r})\n'
                    'p=importlib.util.module_from_spec(s);s.loader.exec_module(p)\n'
                    f'j=p.Journal({str(path)!r},{str(uuid.uuid4())!r},"a"*40,"b"*40,["first","second"])\n'
                    f'with j.stage("first"):\n Path({str(ready)!r}).touch()\n sys.stdin.buffer.read(1)\n')
            child = subprocess.Popen([sys.executable, '-c', code], stdin=subprocess.PIPE,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists())
                child.send_signal(signal.SIGKILL)
                child.communicate(timeout=5)
                state = json.loads(path.read_text())
                self.assertFalse(state['finished'])
                self.assertEqual(state['result'], 'incomplete')
                self.assertEqual([s['state'] for s in state['stages']], ['running', 'pending'])
            finally:
                if child.poll() is None:child.kill()
                child.communicate(timeout=5)


class RunnerProgressTests(unittest.TestCase):
    def exercise(self, flags, failure=None, checkpoint_failure=False, lifecycle_build_failure=False,
                 teardown_problem=None, integrity_problem=None, publication_problem=False, stock_fault=None, connector_fault=None, companion_fault=None):
        """Run the actual orchestrator; every guest/process operation is replaced."""
        with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
            root = Path(folder).resolve()
            for name in ('.tools/native/base-7.9-reviewed/base.qcow2', '.tools/native/bootstrap.key',
                         '.tools/research/readycheck-openbsd-amd64', 'tracked.txt', 'second.txt'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'owned synthetic file')
            image = root / '.tools/native/base-7.9-reviewed/base.qcow2'
            image.chmod(0o400)
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            stack.enter_context(patch.object(ENGINE, 'ROOT', root))
            stack.enter_context(patch.object(ENGINE, 'PINS', {'qcow2_sha256': digest,
                'assets': {'openbsd-7.9-host.id_rsa': {'sha256': digest}}}))
            if '--official-baseline' in flags:
                stack.enter_context(patch.object(ENGINE.BASELINES, 'select', return_value={
                    'kind': 'authenticated-stock-install', 'image': image,
                    'bootstrap': root / '.tools/native/bootstrap.key', 'image_sha256': digest,
                    'bootstrap_public_sha256': 'c'*64}))
                stack.enter_context(patch.object(ENGINE.BASELINES, 'verify_bootstrap'))
            after_cleanup, attempts = [], []
            def git(*args):
                if after_cleanup:
                    attempts.append(args[0])
                    if (integrity_problem == 'head' and args[0] == 'rev-parse' or
                            integrity_problem == 'worktree' and args[0] == 'status'):
                        raise OSError('private finalization marker')
                return ('' if args[0] == 'status' else 'tracked.txt\nsecond.txt' if args[0] == 'ls-files'
                        else 'b'*40 if args[-1] == 'HEAD^{tree}' else 'a'*40)
            def hash_file(path):
                path = Path(path)
                if after_cleanup:
                    attempts.append(path.name)
                    if (integrity_problem == 'baseline' and path == image or
                            integrity_problem == 'source' and path.name == 'tracked.txt'):
                        raise OSError('private finalization marker')
                return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else digest
            stack.enter_context(patch.object(ENGINE, 'git', side_effect=git))
            stack.enter_context(patch.object(ENGINE, 'digest', side_effect=hash_file))
            stack.enter_context(patch.object(ENGINE.PATCHES, 'verify'))
            stack.enter_context(patch.object(ENGINE.BUILD, 'package', return_value={'archive_sha256': digest}))
            stack.enter_context(patch.object(ENGINE.BUILD, 'connector_package', return_value={'archive_sha256': digest}))
            stack.enter_context(patch.object(ENGINE.subprocess, 'run'))
            stack.enter_context(patch.object(ENGINE.subprocess, 'check_output', return_value='synthetic version'))
            stack.enter_context(patch.object(ENGINE, 'qemu_command', return_value=[sys.executable]))
            stack.enter_context(patch.object(ENGINE, 'ssh_config'))
            socket_type = stack.enter_context(patch.object(ENGINE.socket, 'socket'))
            socket_type.return_value.__enter__.return_value.getsockname.return_value = ('127.0.0.1', 12345)
            guest_type = stack.enter_context(patch.object(ENGINE, 'Guest'))
            guest_type.return_value.call.return_value.returncode = 0
            rotate = stack.enter_context(patch.object(ENGINE, 'rotate', return_value=True))
            refresh = stack.enter_context(patch.object(ENGINE, 'patch_guest', return_value={'admitted': True}))
            built = {'receipts': {'binary': digest, 'uid': '32767'},
                     'build_receipts': {'checker': digest, 'program': digest}}
            engine_calls = {}
            for name in ('source_build_guest', 'engine_guest'):
                engine_calls[name] = stack.enter_context(patch.object(ENGINE, name, return_value=built))
            connector_builder = stack.enter_context(patch.object(ENGINE, 'connector_build_guest',
                return_value={**built, 'installed_verified': True}))
            for name in ('relayd_config_guest', 'relayd_contract_guest', 'relayd_traffic_guest'):
                stack.enter_context(patch.object(ENGINE, name, return_value={**built, 'admitted': True}))
            modules = [ENGINE.WIRING, ENGINE.SIGNALS, ENGINE.BODY, ENGINE.LAB_PROXY, ENGINE.LAB_TLS,
                       ENGINE.SENDER, ENGINE.CLIENT_IDENTITY, ENGINE.BACKEND_ISOLATION,
                       ENGINE.REQUEST_WIRE, ENGINE.CONNECTOR, ENGINE.CONFIGURED, ENGINE.MATCHED, ENGINE.PROTOCOL, ENGINE.LIFECYCLE]
            calls = {}
            for module in modules:
                calls[module.__name__] = stack.enter_context(patch.object(module, 'guest_run',
                    return_value={**built, 'admitted': True, 'native_binary': True}))
            for module in (ENGINE.SENDER, ENGINE.BACKEND_ISOLATION):
                stack.enter_context(patch.object(module, 'prepare_guest', return_value={'admitted': True}))
            lifecycle_builder = stack.enter_context(patch.object(ENGINE.LIFECYCLE, 'build_guest',
                return_value={'admitted': not lifecycle_build_failure, 'hashes': {'library': digest, 'control': digest}}))
            lifecycle_execution = stack.enter_context(patch.object(ENGINE.LIFECYCLE, 'execute_guest',
                return_value={**built, 'admitted': True}))
            comparison = calls[ENGINE.CONNECTOR.__name__]
            stock_caddy = '--official-baseline' in flags and '--configured-caddy' in flags
            if stock_caddy:
                built.pop('build_receipts')
                lab = calls[ENGINE.LAB_PROXY.__name__]
                lab.return_value.update(native_program=False, receipts={
                    'program': digest, 'checker': digest, 'engine': digest, 'uid': '32767'})
                configured = calls[ENGINE.CONFIGURED.__name__]
                matched = calls[ENGINE.MATCHED.__name__]
                protocol = calls[ENGINE.PROTOCOL.__name__]
                if connector_fault == 'protocol':
                    protocol.return_value['admitted'] = False
                if connector_fault == 'metrics':
                    matched.return_value['admitted'] = False
                if connector_fault == 'control':
                    lab.return_value['receipts']['program'] = 'e'*64
                elif connector_fault in ('binary', 'uid'):
                    configured.return_value['receipts'] = {**built['receipts'], connector_fault: 'e'*64}
                elif connector_fault in ('native_binary', 'admitted'):
                    configured.return_value[connector_fault] = False
            elif '--official-baseline' in flags and '--lab-proxy' in flags:
                lab = calls[ENGINE.LAB_PROXY.__name__]
                lab.return_value.update(native_program=True, receipts={
                    'uid': '32767', 'program': digest, 'checker': digest, 'engine': digest})
                built['build_receipts'].update(binary=digest, uid='32767')
                if companion_fault == 'missing':
                    del built['build_receipts']['program']
                elif companion_fault == 'mismatch':
                    lab.return_value['receipts']['program'] = 'e'*64
                elif companion_fault == 'partial':
                    lab.return_value.update(admitted=False, transport_diagnostics={'complete': False})
            if connector_fault == 'build':
                connector_builder.side_effect = RuntimeError('private marker')
            elif connector_fault == 'identity':
                comparison.return_value['receipts'] = {'binary': 'e'*64, 'uid': '32767'}
            if failure:
                calls[ENGINE.LAB_PROXY.__name__].side_effect = failure
            if '--stock-failure' in flags:
                case = flags[flags.index('--stock-failure') + 1]
                guest_type.return_value.wait.return_value = b'OpenBSD 7.9 amd64\n'
                transfer = stack.enter_context(patch.object(ENGINE.LIFECYCLE, 'transfer_guest',
                    return_value={'library': digest, 'control': digest}))
                guest_type.return_value.call.return_value = subprocess.CompletedProcess([], 42, b'32767\n', b'')
            if stock_fault:
                phase, error = stock_fault
                operations = {'guest_boot': guest_type.return_value.wait, 'fresh_access': rotate,
                              'patch_refresh': refresh, 'native': calls[ENGINE.LIFECYCLE.__name__]}
                if '--source-build' in flags:
                    operations['native'] = engine_calls['source_build_guest']
                if error is None:
                    operations[phase].return_value = {'admitted': False, 'observed_pass_count': 1}
                else:
                    operations[phase].side_effect = error
            supervisor = Mock()
            supervisor.returncode = 0
            def cleanup(**kwargs):
                work = next((root / '.tools/native-runs').iterdir())
                after_cleanup.append(True)
                pid = 2**31 if teardown_problem == 'pid-range' else 24680
                (work / 'teardown.started.json').write_text(json.dumps({'pid': pid}))
                (work / 'teardown.json').write_text('{' if teardown_problem == 'malformed' else
                    json.dumps({'pid': pid, 'returncode': 0, 'reason': 'controller-eof',
                                'deadline_seconds': int(supervisor_launch.call_args.args[0][3]),
                                'escalated': False, 'teardown_verified': True}))
            supervisor.communicate.side_effect = cleanup
            supervisor_launch = stack.enter_context(patch.object(ENGINE.subprocess, 'Popen', return_value=supervisor))
            if teardown_problem == 'receipt-interrupted':
                stack.enter_context(patch.object(ENGINE.CLEANUP, 'receipt', side_effect=KeyboardInterrupt))
            if teardown_problem == 'nested':
                stack.enter_context(patch.object(ENGINE.CLEANUP, 'receipt', side_effect=RecursionError))
            if teardown_problem == 'interrupted':
                process = stack.enter_context(patch.object(ENGINE.CLEANUP.os, 'kill', side_effect=KeyboardInterrupt))
                group = stack.enter_context(patch.object(ENGINE.CLEANUP.os, 'killpg', side_effect=ProcessLookupError))
            else:
                observe = stack.enter_context(patch.object(ENGINE.CLEANUP, 'process_absent', return_value=True))
            publication = []
            if checkpoint_failure or publication_problem:
                real_save = PROGRESS.atomic_json
                def save(path, value):
                    if publication_problem and Path(path).name == 'report.json':
                        publication.append(value)
                        raise OSError('private publication marker')
                    if checkpoint_failure and Path(path).name == 'progress.json' and (value['finished'] if checkpoint_failure == 'final' else any(s['name'] == 'lab_proxy' and s['state'] == 'running' for s in value['stages'])):
                        raise OSError('private checkpoint failure')
                    return real_save(path, value)
                stack.enter_context(patch.object(PROGRESS, 'atomic_json', side_effect=save))
            output = io.StringIO()
            stack.enter_context(patch.object(sys, 'argv', ['native-engine.py', *flags]))
            with redirect_stdout(output):
                status = ENGINE.run()
            work = next((root / '.tools/native-runs').iterdir())
            if teardown_problem in ('malformed', 'nested', 'pid-range', 'receipt-interrupted'):
                observe.assert_not_called()
            elif teardown_problem == 'interrupted':
                process.assert_called_once_with(24680, 0)
                group.assert_called_once_with(24680, 0)
            if publication_problem:
                report = publication[0]
                self.assertFalse((work / 'report.json').exists())
                summary = json.loads(output.getvalue()[output.getvalue().rfind('\n{')+1:])
                self.assertFalse(summary['passed'])
                self.assertEqual(summary['report_error'], 'report-publication-failed')
                self.assertIsNone(summary['report_sha256'])
            else:
                report = json.loads((work / 'report.json').read_text())
            self.assertEqual(supervisor.communicate.call_count, 1, report.get('error'))
            journal = json.loads((work / 'progress.json').read_text())
            if checkpoint_failure != 'final':
                self.assertEqual(report['progress']['sha256'], hashlib.sha256((work / 'progress.json').read_bytes()).hexdigest())
                self.assertEqual(report['progress']['result'], journal['result'])
            self.assertEqual(report['teardown']['teardown_verified'], teardown_problem is None)
            if '--official-baseline' in flags and '--source-build' in flags:
                self.assertTrue(refresh.call_args.kwargs['official'])
                self.assertIsNotNone(engine_calls['source_build_guest'].call_args.kwargs['stock'])
                engine_calls['engine_guest'].assert_not_called()
                connector_builder.assert_not_called()
                companion = '--lab-proxy' in flags
                self.assertEqual(report['scope'], 'stock-native-companion' if companion else 'stock-native-engine')
                self.assertEqual(engine_calls['source_build_guest'].call_args.kwargs['program'], companion)
                if companion:
                    if companion_fault == 'missing':
                        lab.assert_not_called()
                    else:
                        self.assertEqual(lab.call_args.kwargs['native_program'], digest)
                    for name, call in calls.items():
                        if name != ENGINE.LAB_PROXY.__name__:
                            call.assert_not_called()
                self.assertEqual(report['profile']['deadline_seconds'], 2400)
                self.assertEqual(report['profile']['post_build_reserve_seconds'], 420 if companion else 240)
                self.assertEqual(report['profile']['native_build_deadline_seconds'], 1200)
                if stock_fault:
                    self.assertFalse(report['native_build'])
                    self.assertNotIn('checker', report)
                else:
                    self.assertTrue(report['native_build'] and report['checker']['native_built'])
                    self.assertFalse(report['checker']['host_cross_built'])
            if '--official-baseline' in flags and '--connector-source-build' in flags:
                self.assertTrue(refresh.call_args.kwargs['official'])
                self.assertTrue(engine_calls['engine_guest'].call_args.kwargs['official'])
                if connector_fault == 'control':
                    connector_builder.assert_not_called()
                else:
                    self.assertTrue(connector_builder.call_args.kwargs['official'])
                self.assertFalse(report['native_build'])
                scope = 'stock-configured-caddy' if stock_caddy else 'stock-native-connector'
                if '--matched-resources' in flags:
                    scope = 'stock-protocol-comparison' if '--protocol-comparison' in flags else 'stock-matched-resources'
                if '--stock-identity' in flags:
                    scope = 'stock-client-identity'
                self.assertEqual(report['scope'], scope)
                self.assertEqual(report['profile']['deadline_seconds'], 3600)
                self.assertEqual(report['profile']['connector_build_deadline_seconds'], 3000)
                if connector_fault in ('build', 'control'):
                    comparison.assert_not_called()
                else:
                    self.assertTrue(comparison.call_args.kwargs['require_native'])
                    self.assertEqual(comparison.call_args.kwargs['native_binary'], digest)
                selected = {ENGINE.CONNECTOR.__name__}
                if '--matched-resources' in flags:
                    selected.add(ENGINE.MATCHED.__name__)
                    if '--protocol-comparison' in flags and connector_fault in (None, 'protocol'):
                        selected.add(ENGINE.PROTOCOL.__name__)
                        protocol.assert_called_once_with(guest_type.return_value, work, lab.return_value,
                                                         digest, {'admitted': True}, ENGINE.SENDER,
                                                         identity='--stock-identity' in flags)
                    if connector_fault and connector_fault not in ('metrics', 'protocol'):
                        matched.assert_not_called()
                    else:
                        matched.assert_called_once_with(guest_type.return_value, work, lab.return_value, digest)
                if stock_caddy:
                    selected.update((ENGINE.LAB_PROXY.__name__, ENGINE.CONFIGURED.__name__))
                    self.assertIsNone(lab.call_args.kwargs['native_program'])
                    if connector_fault in ('build', 'identity', 'control'):
                        configured.assert_not_called()
                    else:
                        configured.assert_called_once_with(guest_type.return_value, work, digest, True)
                for name, call in calls.items():
                    if name not in selected:
                        call.assert_not_called()
            if '--stock-failure' in flags:
                for operation in (*engine_calls.values(), lifecycle_builder, lifecycle_execution):
                    operation.assert_not_called()
                for name, operation in calls.items():
                    self.assertEqual(operation.call_count, int(name == ENGINE.LIFECYCLE.__name__ and case == 'test'))
                self.assertEqual(transfer.call_count, int(case in ('transfer', 'guest-exit')))
                self.assertEqual(guest_type.return_value.call.call_count, int(case == 'guest-exit'))
                self.assertEqual(rotate.call_count, int(case != 'ssh'))
                self.assertEqual(refresh.call_count, int(case != 'ssh'))
            if '--lifecycle-components' in flags or '--lifecycle-source-build' in flags:
                for call in engine_calls.values():call.assert_not_called()
                for name, call in calls.items():
                    if name != ENGINE.LIFECYCLE.__name__:call.assert_not_called()
                if '--lifecycle-source-build' in flags:
                    calls[ENGINE.LIFECYCLE.__name__].assert_not_called()
                    lifecycle_builder.assert_called_once()
                    self.assertEqual(lifecycle_builder.call_args.kwargs['official'], '--official-baseline' in flags)
                    if lifecycle_build_failure:lifecycle_execution.assert_not_called()
                    else:lifecycle_execution.assert_called_once()
                    self.assertEqual(report['scope'], 'ordinary-lifecycle-components-native-build')
                    self.assertEqual(report['native_build'], not lifecycle_build_failure)
                    self.assertEqual(report['profile']['deadline_seconds'], 2400)
                    self.assertEqual(report['profile']['post_build_reserve_seconds'], 180)
                    self.assertEqual(report['profile']['native_build_deadline_seconds'], 1200)
                else:
                    if stock_fault:
                        reached = True
                        for name, operation in operations.items():
                            self.assertEqual(operation.call_count, int(reached), name)
                            if name == phase:
                                reached = False
                    else:
                        calls[ENGINE.LIFECYCLE.__name__].assert_called_once()
                    lifecycle_builder.assert_not_called();lifecycle_execution.assert_not_called()
                    self.assertEqual(report['scope'], 'ordinary-lifecycle-components')
                    self.assertFalse(report['native_build'])
            self.assertNotIn('private marker', output.getvalue())
            self.assertNotIn('private checkpoint failure', output.getvalue())
            self.assertNotIn('private finalization marker', output.getvalue())
            self.assertNotIn('private publication marker', output.getvalue())
            self.assertNotIn('build_receipts', output.getvalue())
            if checkpoint_failure is True:
                calls[ENGINE.LAB_PROXY.__name__].assert_not_called()
            for name in ('base.qcow2', 'tracked.txt', 'second.txt', 'rev-parse', 'status'):
                self.assertIn(name, attempts)
            return status, report, journal

    wire = ['--source-build', '--lab-proxy', '--lab-tls', '--sender-containment',
            '--client-identity', '--backend-isolation', '--request-wire']

    def test_selected_profiles_complete_exact_plans_without_launching_guest(self):
        for flags in ([], ['--official-baseline', '--source-build'], ['--lifecycle-components'], ['--lifecycle-components', '--official-baseline'], ['--lifecycle-source-build'],
                      ['--lifecycle-source-build', '--official-baseline'], self.wire,
                      ['--lab-proxy', '--connector-comparison', '--connector-source-build', '--configured-caddy'],
                      ['--relayd-traffic', '--relayd-generations', '--relayd-signals', '--relayd-contract', '--relayd-body']):
            with self.subTest(flags=flags):
                status, report, journal = self.exercise(flags)
                self.assertEqual(status, 0)
                self.assertTrue(report['passed'])
                self.assertTrue(all(s['state'] == 'completed' for s in journal['stages']))

    def test_stock_companion_requires_native_identity_and_complete_result(self):
        for fault in (None, 'missing', 'mismatch', 'partial'):
            with self.subTest(fault=fault):
                status, report, journal = self.exercise(
                    ['--official-baseline', '--source-build', '--lab-proxy'], companion_fault=fault)
                self.assertEqual(status, int(bool(fault)))
                self.assertEqual(report['passed'], fault is None)
                self.assertTrue(journal['finished'] and journal['teardown_verified'])
                self.assertEqual(report['progress']['stopped_stage'], 'lab_proxy' if fault else None)
                if fault == 'partial':
                    self.assertFalse(report['lab_proxy']['transport_diagnostics']['complete'])

    def test_stock_engine_failure_has_no_fallback(self):
        status, report, journal = self.exercise(
            ['--official-baseline', '--source-build'], stock_fault=('native', RuntimeError('private marker')))
        self.assertEqual(status, 1)
        self.assertFalse(report['passed'])
        self.assertEqual(report['progress']['stopped_stage'], 'native')
        self.assertTrue(journal['finished'] and journal['teardown_verified'])

    def test_stock_identity_requires_protocol_admission(self):
        for fault in (None, 'protocol'):
            status, report, journal = self.exercise(
                ['--official-baseline', '--lab-proxy', '--connector-comparison', '--connector-source-build',
                 '--configured-caddy', '--matched-resources', '--protocol-comparison', '--stock-identity'],
                connector_fault=fault)
            self.assertEqual(status, int(bool(fault)))
            self.assertEqual(report['passed'], fault is None)

    def test_protocol_after_matched_admission(self):
        for fault, stopped in ((None, None), ('metrics','matched_resources'), ('protocol','protocol_comparison')):
            with self.subTest(fault=fault):
                status, report, journal = self.exercise(
                    ['--official-baseline', '--lab-proxy', '--connector-comparison', '--connector-source-build',
                     '--configured-caddy', '--matched-resources', '--protocol-comparison'], connector_fault=fault)
                self.assertEqual(status, int(bool(fault)))
                self.assertEqual(report['passed'], fault is None)
                self.assertEqual([s['name'] for s in journal['stages'][-3:]],
                                 ['matched_resources', 'protocol_comparison', 'subset_gate'])
                self.assertEqual(report['progress']['stopped_stage'], stopped)

    def test_matched_only_after_configured_admission(self):
        for fault, stopped in ((None, None), ('admitted','configured_caddy'),
                               ('identity','connector_comparison'), ('metrics','matched_resources')):
            with self.subTest(fault=fault):
                status, report, journal = self.exercise(
                    ['--official-baseline', '--lab-proxy', '--connector-comparison',
                     '--connector-source-build', '--configured-caddy', '--matched-resources'],
                    connector_fault=fault)
                self.assertEqual(status, int(bool(fault)))
                self.assertEqual(report['passed'], fault is None)
                self.assertEqual([s['name'] for s in journal['stages'][-3:]],
                                 ['configured_caddy', 'matched_resources', 'subset_gate'])
                self.assertEqual(report['progress']['stopped_stage'], stopped)
                self.assertTrue(journal['finished'] and journal['teardown_verified'])

    def test_stock_configured_caddy_requires_controls_and_same_native_output(self):
        for fault in (None, 'control', 'build', 'identity', 'binary', 'uid', 'native_binary', 'admitted'):
            with self.subTest(fault=fault):
                status, report, journal = self.exercise(
                    ['--official-baseline', '--lab-proxy', '--connector-comparison',
                     '--connector-source-build', '--configured-caddy'], connector_fault=fault)
                self.assertEqual(status, int(bool(fault)))
                self.assertEqual(report['passed'], fault is None)
                self.assertEqual([stage['name'] for stage in journal['stages']], [
                    'guest_boot', 'fresh_access', 'patch_refresh', 'native', 'lab_proxy',
                    'connector_native_build', 'connector_comparison', 'configured_caddy', 'subset_gate'])
                phase = {None: None, 'control': 'lab_proxy', 'build': 'connector_native_build',
                         'identity': 'connector_comparison'}.get(fault, 'configured_caddy')
                self.assertEqual(report['progress']['stopped_stage'], phase)
                self.assertTrue(journal['finished'] and journal['teardown_verified'])

    def test_stock_connector_refuses_build_failure_and_execution_drift(self):
        for fault, phase in ((None, None), ('build', 'connector_native_build'),
                             ('identity', 'connector_comparison')):
            with self.subTest(fault=fault):
                status, report, journal = self.exercise(
                    ['--official-baseline', '--connector-comparison', '--connector-source-build'],
                    connector_fault=fault)
                self.assertEqual(status, int(bool(fault)))
                self.assertEqual(report['passed'], fault is None)
                self.assertEqual(report['progress']['stopped_stage'], phase)
                self.assertTrue(journal['finished'] and journal['teardown_verified'])

    def test_failure_interrupt_timeout_skip_later_scopes_and_still_cleanup(self):
        for failure in (RuntimeError('private marker'), KeyboardInterrupt(),
                        subprocess.TimeoutExpired(['private marker'], 1)):
            with self.subTest(kind=type(failure).__name__):
                status, report, journal = self.exercise(self.wire, failure=failure)
                self.assertEqual(status, 1)
                self.assertFalse(report['passed'])
                index = next(i for i,s in enumerate(journal['stages']) if s['name'] == 'lab_proxy')
                self.assertTrue(all(s['state'] == 'completed' for s in journal['stages'][:index]))
                self.assertIn(journal['stages'][index]['state'], ('failed', 'interrupted'))
                self.assertTrue(all(s['state'] == 'not-run' for s in journal['stages'][index+1:]))

    def test_checkpoint_failure_prevents_operation_and_still_cleanup(self):
        status, report, journal = self.exercise(self.wire, checkpoint_failure=True)
        self.assertEqual(status, 1)
        row = next(s for s in journal['stages'] if s['name'] == 'lab_proxy')
        self.assertEqual((row['state'], row['error_class']), ('failed', 'checkpoint'))

    def test_stock_failure_checkpoints_never_grant_success(self):
        for case, stage in [('ssh', 'guest_boot'), ('transfer', 'native'),
                            ('test', 'subset_gate'), ('guest-exit', 'native')]:
            with self.subTest(case=case):
                status, report, journal = self.exercise(['--official-baseline', '--stock-failure', case])
                self.assertEqual(status, 1)
                self.assertFalse(report['passed'])
                self.assertNotIn('native_subset_passed', report)
                self.assertEqual(report['scope'], 'stock-failure-only')
                self.assertEqual(report['stock_guest_os'], 'OpenBSD 7.9 amd64')
                self.assertEqual(report['stock_failure_requested'], case)
                self.assertEqual(report['stock_failure_observed'], case)
                self.assertEqual(report['progress']['stopped_stage'], stage)
                self.assertEqual(journal['result'], 'failed')
                self.assertTrue(journal['finished'] and journal['teardown_verified'])
                self.assertEqual('transfer_hashes' in report, case in ('transfer', 'guest-exit'))
                self.assertEqual('native' in report, case == 'test')
                if case == 'guest-exit':
                    self.assertEqual(report['guest_exit'], {'uid': 32767, 'returncode': 42})

    def test_stock_failure_requires_the_requested_observation(self):
        status, report, journal = self.exercise(['--official-baseline', '--stock-failure', 'test'],
                                                stock_fault=('native', OSError('private marker')))
        self.assertEqual(status, 1)
        self.assertNotIn('stock_failure_observed', report)
        self.assertEqual(report['progress']['stopped_stage'], 'native')
        self.assertTrue(journal['teardown_verified'])
        for code, output, err in [(0, b'32767\n', b''), (255, b'', b''), (42, b'0\n', b''),
                                  (42, b'32767\n', b'unexpected')]:
            with self.subTest(code=code, output=output, err=err):
                guest, report = Mock(), {}
                guest.call.return_value = subprocess.CompletedProcess([], code, output, err)
                with self.assertRaisesRegex(RuntimeError, 'unexpected stock guest exit'):
                    ENGINE.observe_guest_exit(guest, report)
                self.assertEqual(report, {})

    def test_stock_guest_failures_stop_later_operations_and_finish_cleanup(self):
        phases = ['guest_boot', 'fresh_access', 'patch_refresh', 'native', 'subset_gate']
        for phase, error, category in (
                ('guest_boot', TimeoutError(), 'timeout'),
                ('fresh_access', RuntimeError('private marker'), 'operation'),
                ('patch_refresh', subprocess.TimeoutExpired(['private marker'], 1), 'timeout'),
                ('patch_refresh', OSError('private marker'), 'operation'),
                ('native', KeyboardInterrupt(), 'interrupted'),
                ('native', OSError('private marker'), 'operation'),
                ('native', None, 'operation')):
            with self.subTest(phase=phase, category=category, fault=type(error).__name__):
                status, report, journal = self.exercise(
                    ['--lifecycle-components', '--official-baseline'], stock_fault=(phase, error))
                self.assertEqual(status, 1)
                self.assertFalse(report['passed'])
                self.assertNotIn('native_subset_passed', report)
                self.assertTrue(journal['finished'])
                self.assertTrue(journal['teardown_verified'])
                self.assertEqual(report['error_class'], category)
                self.assertEqual([s['name'] for s in journal['stages']], phases)
                index = phases.index(phase)
                state = 'interrupted' if category == 'interrupted' else 'failed'
                self.assertEqual(journal['result'], state)
                self.assertEqual([s['state'] for s in journal['stages']],
                                 ['completed'] * index + [state] + ['not-run'] * (4 - index))
                self.assertEqual(journal['stages'][index]['error_class'], category)
                self.assertTrue(all(report[gate] for gate in
                    ('baseline_unchanged', 'source_unchanged', 'head_unchanged', 'worktree_clean')))
                if error is None:
                    self.assertFalse(report['native']['admitted'])
                    self.assertEqual(report['native']['observed_pass_count'], 1)

    def test_controller_abort_stages_fail_and_finalize(self):
        for trigger, phase in (('boot', 'guest_boot'), ('ssh', 'guest_boot'),
                               ('auth', 'fresh_access'), ('transfer', 'patch_refresh'),
                               ('test', 'subset_gate')):
            with self.subTest(trigger=trigger):
                status, report, journal = self.exercise(['--inject-failure', trigger])
                self.assertEqual(status, 1)
                self.assertFalse(report['passed'])
                self.assertTrue(journal['finished'])
                self.assertTrue(journal['teardown_verified'])
                self.assertEqual(journal['result'], 'failed')
                stages = journal['stages']
                index = next(i for i, row in enumerate(stages) if row['name'] == phase)
                self.assertEqual(stages[index]['state'], 'failed')
                self.assertTrue(all(row['state'] == 'completed' for row in stages[:index]))
                self.assertTrue(all(row['state'] == 'not-run' for row in stages[index+1:]))

    def test_final_checkpoint_failure_preserves_report_and_cannot_pass(self):
        status, report, journal = self.exercise(self.wire, checkpoint_failure='final')
        self.assertEqual(status, 1)
        self.assertFalse(report['passed'])
        self.assertEqual(report['progress_error'], 'checkpoint-finalization-failed')
        self.assertNotIn('progress', report)
        self.assertFalse(journal['finished'])

    def test_teardown_faults_preserve_report_and_integrity(self):
        for fault in ('malformed', 'nested', 'pid-range', 'interrupted', 'receipt-interrupted'):
            with self.subTest(fault=fault):
                status, report, journal = self.exercise(['--lifecycle-components'], teardown_problem=fault)
                self.assertEqual(status, 1)
                self.assertFalse(report['passed'])
                for gate in ('baseline_unchanged', 'source_unchanged', 'head_unchanged', 'worktree_clean'):
                    self.assertTrue(report[gate])
                    self.assertEqual(report['integrity']['gates'][gate], 'passed')
                self.assertTrue(journal['finished'])
                teardown = report['teardown']
                if fault == 'interrupted':
                    self.assertEqual(teardown['receipt_status'], 'valid')
                    self.assertTrue(teardown['reported_teardown_verified'])
                    self.assertFalse(teardown['independent_process_absent'])
                    self.assertTrue(teardown['independent_group_absent'])
                elif fault == 'receipt-interrupted':
                    self.assertEqual(teardown['receipt_status'], 'unreadable')
                else:
                    self.assertEqual(teardown['receipt_status'], 'invalid')

    def test_independent_integrity_failures_still_finalize_and_cannot_pass(self):
        for name in ('baseline', 'source', 'head', 'worktree'):
            with self.subTest(gate=name):
                status, report, journal = self.exercise(['--lifecycle-components'], integrity_problem=name)
                self.assertEqual(status, 1)
                self.assertFalse(report['passed'])
                self.assertTrue(report['teardown']['teardown_verified'])
                self.assertTrue(journal['finished'])
                self.assertEqual(list(report['integrity']['gates'].values()).count('unavailable'), 1)
                if name == 'source':
                    self.assertEqual(report['integrity']['unreadable_source_count'], 1)
                    self.assertEqual(report['integrity']['source_file_count'], 2)

    def test_report_publication_failure_returns_fixed_failed_summary(self):
        status, report, journal = self.exercise(['--lifecycle-components'], publication_problem=True)
        self.assertEqual(status, 1)
        self.assertFalse(report['passed'])
        self.assertTrue(report['teardown']['teardown_verified'])
        self.assertTrue(journal['finished'])
