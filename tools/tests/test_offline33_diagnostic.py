# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic snapshots only. Never open the host's logs or launch a guest."""
import json
from pathlib import Path
import subprocess
import unittest

CHECKER = Path(__file__).resolve().parents[1] / 'native/offline33-diagnostic.pl'
STOCK = '65ba23dc043f0156dc1b9343b82ff20ec96a982f6c742c6a7868828bd706d94f'
EVENT = ('Dec 30 17:00:00 fixture aegvium: qualified=0 source=inspector-reported '
         'seq=1 lost=0 overwritten=0 total=1 result=5 flags=7 prejob=0 gap=0 '
         'invalid=0 sink_lost=0 supervisor_phase=1 supervisor_target=0 offline_steps=1,2,9\n')
OTHER = 'Dec 30 17:00:00 fixture unrelated: ready\n'


class OfflineDiagnosticTests(unittest.TestCase):
    def observe(self, left='', right='', mark=(), *, config=STOCK, ids=('1,2', '1,3'),
                failure=None):
        data = [config, [ids[0], left], [ids[1], right], *mark]
        run = subprocess.run(
            ['perl', '-MJSON::PP', '-e',
             'require $ARGV[0]; print observe(@{decode_json(<STDIN>)});', str(CHECKER)],
            input=json.dumps(data), text=True, capture_output=True, timeout=5)
        if failure:
            self.assertNotEqual(run.returncode, 0)
            self.assertEqual(run.stdout, '')
            self.assertEqual(run.stderr.strip(), failure)
            return
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, '')
        summary, checkpoint = run.stdout.splitlines()
        stage = len(mark) and int(mark[0])
        name = ['prestart', 'begin', 'first', 'restart', 'second', 'stopped'][stage]
        n = int(stage in (2, 4))
        self.assertEqual(summary, f'DIAG stage={name} daemon={n} messages={n} logical={n}')
        return checkpoint.split()

    def begin(self, left='', right=''):
        return self.observe(left, right, self.observe(left, right))

    def test_stopped_prefix_and_startup(self):
        repeat = 'last message repeated 2 times\n'
        boot = OTHER + repeat
        mark = self.observe(OTHER, boot)
        start = self.observe(OTHER, boot + OTHER, mark)
        self.observe(OTHER + EVENT, boot + OTHER + EVENT, start)
        self.observe(OTHER, boot + repeat, mark, failure='ambiguous log')
        self.observe(OTHER, boot.upper(), mark, failure='changed baseline')
        self.observe(OTHER + EVENT, boot + EVENT, mark, failure='unexpected destination count')
        self.observe(OTHER, boot + EVENT, failure='prior diagnostic')
        self.observe(OTHER, boot + 'aegvium: incomplete\n', failure='prior diagnostic')
        self.observe(OTHER, boot + '\0\n', failure='ambiguous log')

    def test_two_fresh_owners_with_identical_events(self):
        # Mirror the retained counts and equality, without replaying guest data.
        start = self.begin(OTHER)
        first = self.observe(OTHER + EVENT, EVENT, start)
        restart = self.observe(OTHER + EVENT, EVENT + OTHER, first)
        left, right = OTHER + EVENT * 2, EVENT + OTHER + EVENT
        second = self.observe(left, right, restart)
        self.assertEqual(self.observe(left, right, second), ['END'])
        for checkpoint, a, b in [(first, OTHER + EVENT, EVENT), (second, left, right)]:
            self.observe(a + EVENT, b + EVENT, checkpoint, failure='unexpected destination count')

    def test_missing_extra_or_unpaired(self):
        start = self.begin()
        for a, b in [('', ''), ('', EVENT), (EVENT, '')]:
            self.observe(a, b, start, failure='unexpected destination count')
        for a, b in [(2, 0), (2, 1), (1, 2), (2, 2)]:
            self.observe(EVENT * a, EVENT * b, start, failure='duplicate in destination')
        self.observe(EVENT, EVENT.replace('17:00', '17:01'), start,
                     failure='different destination records')
        self.observe(EVENT, EVENT, failure='prior diagnostic')

    def test_classification_and_loss(self):
        start = self.begin()
        for field in ('qualified', 'seq', 'lost', 'overwritten', 'total', 'result',
                      'flags', 'prejob', 'gap', 'invalid', 'sink_lost'):
            bad = EVENT.replace(' ' + field + '=', ' ' + field + '=9')
            self.observe(bad, bad, start, failure='invalid diagnostic')
        for bad in (EVENT.replace('inspector-reported', 'unknown'),
                    EVENT.replace('aegvium:', 'unrelated:'), EVENT[:-2] + 'x\n'):
            self.observe(bad, bad, start, failure='invalid diagnostic')
        self.observe(EVENT, EVENT + 'last message repeated 2 times\n', start,
                     failure='ambiguous log')
        self.observe(EVENT[:-1], EVENT, start, failure='partial log')

    def test_offline_steps(self):
        start = self.begin()
        for suffix in ('', ' offline_steps=2,1,9', ' offline_steps=1,2',
                       ' offline_steps=1,2,9,9', ' offline_steps=1,1,9'):
            bad = EVENT.replace(' offline_steps=1,2,9', suffix)
            self.observe(bad, bad, start, failure='invalid diagnostic')

    def test_binding(self):
        self.observe(config='0' * 64, failure='unknown routing')
        self.observe(ids=('1,2', '1,2'), failure='aliased destinations')
        start = self.begin(OTHER, OTHER)
        for left in ('', OTHER.upper() + EVENT):
            self.observe(left, OTHER + EVENT, start, failure='changed baseline')
        self.observe(OTHER + EVENT, OTHER + EVENT, start, ids=('2,2', '1,3'),
                     failure='changed baseline')
        self.observe(OTHER, OTHER, ['3', *start[1:]], failure='changed baseline')
        self.observe(mark=['END'], failure='invalid checkpoint')
