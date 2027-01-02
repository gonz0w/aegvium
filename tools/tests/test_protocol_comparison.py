# SPDX-License-Identifier: BSD-3-Clause
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

spec = importlib.util.spec_from_file_location('protocol', Path(__file__).resolve().parents[1]/'protocol-comparison.py')
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.hashes = {k: str(i)*64 for i,k in enumerate(
            ('engine','program','checker','profile','open','protected','relayd','connector','marker'))}
        self.prepared = {'relay_uid': 99, 'hashes': self.hashes,
                         'preflight': {'admitted': True, 'receipts': {'protected-loaded':'d'*64},
                                       'before_views': {v:'a'*64 for v in P.VIEWS}}}
        lines = ['SENDER\t'+k+'\t'+self.hashes[k] for k in ('engine','program','checker','profile','open','protected')]
        lines += ['SENDER\trelay-uid\t99','SENDER\tuid\t32767','SENDER\trelayd\t'+'6'*64,'SENDER\tconnector\t'+'7'*64]
        for arm in ('caddy','companion'):
            if arm == 'companion':
                lines.append('SENDER-PHASE\tprotected\tprotected\t'+'5'*64+'\t'+'d'*64)
            lines.append('=== RUN   TestProtocolComparison')
            for case in ('initial','reuse','fixed','chunked','finite'):
                flags = 'false\ttrue' if arm == 'companion' else ('false\tfalse' if case == 'initial' else 'true\tfalse')
                lines.append(f'PROTOCOL\t{arm}\t{case}\t200\thttp/1.1\t1\t{flags}\tfalse')
            lines += ['PROTOCOL-CLEAN '+arm, '--- PASS: TestProtocolComparison (3.01s)', 'PASS']
        lines += ['SENDER-COUNTER\tprotected\taegvium-sender-allow\t6\t10\t100\t0\t0\t10\t100\t6',
                  'SENDER-COUNTER\tprotected\taegvium-sender-deny\t0\t0\t0\t0\t0\t0\t0\t0',
                  'SENDER-DAEMON\tprotected\t'+'e'*64,'SENDER-STOP\tprotected\tverified']
        lines += ['SENDER-RESTORE\t'+v+'\t'+'a'*64 for v in P.VIEWS]
        lines += ['SENDER\tpf-restored\tverified','SENDER\tcleanup\tverified']
        self.lines = lines

    def admit(self, lines):
        return P.admit('\n'.join(lines), self.hashes, self.prepared)

    def test_complete_and_ordered(self):
        self.assertEqual(len(self.admit(self.lines)['rows']), 10)
        for i in range(len(self.lines)):
            for replacement in ([], [self.lines[i]]*2):
                with self.subTest(index=i), self.assertRaises(ValueError):
                    self.admit(self.lines[:i]+replacement+self.lines[i+1:])

    def test_identity_effects_tls_counters_restoration(self):
        for old,new in [('32767','0'), ('7'*64,'9'*64), ('200','204'), ('http/1.1','h2'),
                        ('\t1\ttrue','\t0\ttrue'), ('\ttrue\tfalse','\tfalse\tfalse'),
                        ('\t100\t6','\t100\t5'), ('\t6\t10\t100','\t6\t10\t99'), ('d'*64,'b'*64),
                        ('a'*64,'c'*64), ('protected','open'), ('chunked','fixed'), ('PASS','SKIP')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.admit([line.replace(old,new) for line in self.lines])
        changed = [line.removesuffix('false')+'true' if '\tfinite\t' in line else line for line in self.lines]
        self.assertTrue(self.admit(changed)['rows'][-1]['early'])

    def test_failed_supervisor_never_admits(self):
        guest = Mock()
        def call(command, **kwargs):
            kwargs['output'].write('\n'.join(self.lines).encode())
            return Mock(returncode=1)
        guest.call.side_effect = call
        with tempfile.TemporaryDirectory() as root:
            result = P.guest_run(guest, Path(root), {'receipts':self.hashes}, '7'*64, self.prepared, Mock())
        self.assertFalse(result['admitted'])

    def test_stock_identity_order_binding_and_restoration(self):
        extra = ['SENDER-ALIAS\tactive', '=== RUN   TestStockClientIdentity',
                 'PROTOCOL-IDENTITY\tdefault\t200\t1', 'PROTOCOL-IDENTITY\ttuple\t452\t0',
                 'PROTOCOL-IDENTITY\taddress\t451\t0', 'PROTOCOL-IDENTITY\trecovery\t200\t1',
                 '--- PASS: TestStockClientIdentity (8.42s)', 'PASS', 'SENDER-ALIAS\trestored']
        index = next(i for i,line in enumerate(self.lines) if line.startswith('SENDER-COUNTER'))
        def admit(rows, states=10):
            lines = self.lines[:index]+rows+self.lines[index:]
            lines[index+len(rows)] = lines[index+len(rows)].rsplit('\t',1)[0]+'\t'+str(states)
            return P.admit('\n'.join(lines), self.hashes, self.prepared, identity=True)
        self.assertEqual(len(admit(extra)['identity']), 4)
        for i in range(len(extra)):
            for replacement in ([], [extra[i]]*2, [extra[i]+'0']):
                with self.subTest(i=i), self.assertRaises(ValueError):
                    admit(extra[:i]+replacement+extra[i+1:])
        with self.assertRaises(ValueError):
            admit(extra, 9)
        with self.assertRaises(ValueError):
            self.admit(self.lines[:index]+extra+self.lines[index:])
