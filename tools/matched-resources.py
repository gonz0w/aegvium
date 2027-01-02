# SPDX-License-Identifier: BSD-3-Clause
"""Admit one ordered pair of owned resource traces, never a performance gate."""
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PLAN = [
    ('warm', [200], 1, False),
    ('steady', [200]*16, 16, False),
    ('rejected', [200], 1, True),
    ('replacement', [200, 200, 421], 2, True),
    ('rollback', [200, 421], 1, True),
    ('outage', [502], 0, False),
    ('recovery', [200], 1, False),
]
ARMS = ('caddy', 'companion')


def validate(rows):
    if len(rows) != 2*len(PLAN):
        raise ValueError('incomplete matched comparison')
    fields = {'arm','phase','processes','cpu_ms','rss_kib','config_bytes','latency_us',
              'status','effects','connections','reload_us','observed_processes','checker_exec'}
    for i, arm in enumerate(ARMS):
        count = initial = None
        previous = 0
        for row, (phase, status, effects, reload) in zip(rows[i*len(PLAN):], PLAN):
            if (type(row) is not dict or set(row) != fields or row['arm'] != arm or row['phase'] != phase
                    or row['status'] != status or any(type(x) is not int for x in row['status'])
                    or row['effects'] != effects or row['connections'] != len(status)):
                raise ValueError('matched phase or service outcome changed')
            if (any(type(row[k]) is not int or row[k] < 0 for k in fields-{'arm','phase','latency_us','status','checker_exec'})
                    or type(row['latency_us']) is not list or len(row['latency_us']) != len(status)
                    or any(type(x) is not int or x <= 0 for x in row['latency_us'])
                    or (row['reload_us'] > 0) != reload or not row['rss_kib'] or not row['config_bytes']
                    or row['cpu_ms'] < previous):
                raise ValueError('invalid resource measurement')
            proof = row['checker_exec']
            if (type(proof) is not bool or (proof and arm != 'companion')
                    or row['observed_processes'] != row['processes'] + int(proof)):
                raise ValueError('inconsistent checker evidence')
            if count is None:
                count, initial = row['processes'], row['config_bytes']
            if (count != row['processes'] or (count != 1 if arm == 'caddy' else count != 6)
                    or (phase != 'replacement' and row['config_bytes'] != initial)):
                raise ValueError('process or configuration drift')
            previous = row['cpu_ms']
    return rows


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError('duplicate resource field')
    return dict(pairs)


def admit(text, identities):
    rows, receipts, cleaned = [], {}, []
    for line in text.splitlines():
        if line.startswith('MATCHED-CHANGE'):
            raise ValueError('serving process change')
        if line.startswith('MATCHED '):
            rows.append(json.loads(line[8:], object_pairs_hook=unique))
        elif line.startswith('MATCHED-CLEAN '):
            if len(rows) != (len(cleaned)+1)*len(PLAN):
                raise ValueError('premature cleanup')
            cleaned.append(line.split(' ',1)[1])
        elif line.startswith('LAB\t'):
            _, key, value = line.split('\t')
            if key in receipts:
                raise ValueError('duplicate matched receipt')
            receipts[key] = value
    wanted = dict(identities, cleanup='verified', syntax='accepted')
    wanted.update({'uid-'+arm:'32767' for arm in ARMS})
    wanted['tls-cleanup'] = 'verified'
    daemon = receipts.get('daemon-log','')
    if (not re.fullmatch('[0-9a-f]{64}',daemon) or receipts != {**wanted,'daemon-log':daemon}
            or cleaned != list(ARMS) or text.splitlines().count('PASS') != 2
            or re.findall(r'^--- PASS: (\S+)',text,re.M) != ['TestMatchedResources']*2
            or '--- FAIL:' in text or '--- SKIP:' in text):
        raise ValueError('matched identity, completion or cleanup mismatch')
    return {'admitted':True, 'rows':validate(rows), 'receipts':receipts}


def guest_run(guest, work, controls, binary):
    identities = {k:controls['receipts'][k] for k in ('engine','program','checker','profile','relayd')}
    identities['connector'] = binary
    if not all(re.fullmatch('[0-9a-f]{64}',v) for v in identities.values()):
        raise ValueError('invalid serving identity')
    script = (ROOT/'tools/native/lab-proxy.sh').read_bytes()
    for k in ('engine','program','checker','profile'):
        script = script.replace((k.upper()+'_SHA256').encode(), identities[k].encode())
    script = b'MATCHED_BINARY='+binary.encode()+b'\n'+script
    log = work/'matched-resources.log'
    with log.open('wb') as output:
        reply = guest.call('sh -s', data=script, seconds=300, output=output)
    data = log.read_bytes()
    result = dict(admitted=False, supervisor_exit=reply.returncode,
                  log_sha256=hashlib.sha256(data).hexdigest())
    if reply.returncode:
        # The caller records this failure before stopping the profile.
        result['membership_change'] = any(line.startswith(b'MATCHED-CHANGE ')
                                          for line in data.splitlines())
        return result
    result.update(admit(data.decode(), identities))
    return result
