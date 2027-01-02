# SPDX-License-Identifier: BSD-3-Clause
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

spec = importlib.util.spec_from_file_location("matched", Path(__file__).resolve().parents[1] / "matched-resources.py")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class MatchedTests(unittest.TestCase):
    def rows(self):
        return [dict(arm=arm, phase=phase, processes=count, observed_processes=count, checker_exec=False, cpu_ms=10*i, rss_kib=1024,
                     config_bytes=200, latency_us=[10]*len(status), status=status, effects=effects,
                     connections=len(status), reload_us=10 if reload else 0)
                for arm, count in [('caddy', 1), ('companion', 6)]
                for i, (phase, status, effects, reload) in enumerate(M.PLAN)]

    def test_matched(self):
        rows = self.rows()
        self.assertEqual(M.validate(rows), rows)
        for key, value in [('arm','companion'), ('rss_kib',True), ('processes',2), ('cpu_ms',-1),
                           ('status',[True]), ('connections',0), ('effects',0), ('latency_us',[0]),
                           ('config_bytes',0), ('reload_us',1), ('extra',0)]:
            with self.subTest(key=key):
                bad = copy.deepcopy(rows)
                bad[0][key] = value
                with self.assertRaises(ValueError):
                    M.validate(bad)
        for bad in (rows[:-1], rows[::-1], rows+rows[:1], [*rows[:1], *rows[:1], *rows[2:]]):
            with self.assertRaises(ValueError):
                M.validate(bad)

    def test_checker_evidence_never_excuses_turnover(self):
        rows = self.rows()
        rows[10].update(observed_processes=7, checker_exec=True)
        self.assertEqual(M.validate(rows), rows)
        for i, change in [(10, dict(checker_exec=False)), (10, dict(checker_exec=1)),
                          (10, dict(observed_processes=8)), (10, dict(observed_processes=True)),
                          (10, dict(processes=5, observed_processes=6)),
                          (0, dict(observed_processes=2, checker_exec=True))]:
            bad = copy.deepcopy(rows)
            bad[i].update(change)
            with self.subTest(i=i, change=change), self.assertRaises(ValueError):
                M.validate(bad)
        for row in rows[7:]:
            row.update(processes=5, observed_processes=5, checker_exec=False)
        with self.assertRaises(ValueError):
            M.validate(rows)

    def test_recovery_and_reload(self):
        for i, key, value in [(2,'reload_us',0),(3,'status',[200]*3),(4,'cpu_ms',0),
                              (5,'effects',1),(6,'status',[502]),(13,'processes',3)]:
            rows = self.rows()
            rows[i][key] = value
            with self.subTest(i=i,key=key), self.assertRaises(ValueError):
                M.validate(rows)


    def test_trace_and_supervision(self):
        hashes = {k:'b'*64 for k in ('program','checker','relayd','engine','connector','profile')}
        receipts = dict(hashes, syntax='accepted', cleanup='verified')
        receipts.update({'uid-'+arm:'32767' for arm in M.ARMS})
        receipts.update({'tls-cleanup':'verified','daemon-log':'a'*64})
        lines = ['LAB\t'+k+'\t'+v for k,v in receipts.items()]
        for arm in M.ARMS:
            lines.extend('MATCHED '+json.dumps(r) for r in self.rows() if r['arm']==arm)
            lines.extend(['MATCHED-CLEAN '+arm,'--- PASS: TestMatchedResources (1.00s)','PASS'])
        text = '\n'.join(lines)
        self.assertTrue(M.admit(text,hashes)['admitted'])
        for bad in (text+'\nMATCHED-CHANGE arm=companion', text.replace('32767','0'), text.replace('MATCHED-CLEAN caddy',''),
                    text.replace('b'*64,'e'*64,1), text+'\nPASS', text+'\n--- SKIP: other',
                    text.replace('{"arm"', '{"effects":1,"arm"',1), text+'\n'+lines[0]):
            with self.assertRaises(ValueError):
                M.admit(bad,hashes)

    def test_failed_sample_preserves_only_status_and_digest(self):
        hashes = {k:'b'*64 for k in ('program','checker','relayd','engine','profile')}
        data = b'MATCHED-CHANGE arm=companion phase=rejected before=6 after=7\nprivate detail\n'
        guest = Mock()
        def call(command, **kwargs):
            kwargs['output'].write(data)
            return Mock(returncode=1)
        guest.call.side_effect = call
        with tempfile.TemporaryDirectory() as root:
            result = M.guest_run(guest, Path(root), {'receipts':hashes}, 'c'*64)
            self.assertEqual(result, dict(admitted=False, supervisor_exit=1, membership_change=True,
                                          log_sha256=hashlib.sha256(data).hexdigest()))
            self.assertEqual((Path(root)/'matched-resources.log').read_bytes(), data)
        guest.call.assert_called_once()
