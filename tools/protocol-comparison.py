# SPDX-License-Identifier: BSD-3-Clause
"""Ordinary TLS/HTTP comparison with a protected guest-only sender."""
import hashlib
import re

CASES = ('initial', 'reuse', 'fixed', 'chunked', 'finite')
VIEWS = ('rules', 'interfaces', 'timeouts', 'memory', 'anchors', 'tables', 'config', 'enabled')
SHA = re.compile('[0-9a-f]{64}')


def admit(text, hashes, prepared, *, identity=False):
    pre = prepared['preflight']
    if (not pre['admitted'] or set(pre['before_views']) != set(VIEWS)
            or not all(SHA.fullmatch(v) for v in hashes.values())):
        raise ValueError('invalid protocol identities')
    events = iter(line for line in text.splitlines() if line.startswith(
        ('PROTOCOL', 'SENDER', '=== RUN', '--- ', 'PASS', 'FAIL', 'SKIP')))

    def take():
        return next(events, '').split('\t')

    def require(*fields):
        if take() != list(fields):
            raise ValueError('protocol receipt missing, reordered or changed: '+fields[0])

    for key in ('engine', 'program', 'checker', 'profile', 'open', 'protected'):
        require('SENDER', key, hashes[key])
    require('SENDER', 'relay-uid', str(prepared['relay_uid']))
    require('SENDER', 'uid', '32767')
    require('SENDER', 'relayd', hashes['relayd'])
    require('SENDER', 'connector', hashes['connector'])
    rows = []
    for arm in ('caddy', 'companion'):
        if arm == 'companion':
            require('SENDER-PHASE', 'protected', 'protected', hashes['protected'], pre['receipts']['protected-loaded'])
        require('=== RUN   TestProtocolComparison')
        for case in CASES:
            fields = take()
            expected = ['PROTOCOL', arm, case, '200', 'http/1.1', '1',
                        str(arm == 'caddy' and case != 'initial').lower(), str(arm == 'companion').lower()]
            if fields[:-1] != expected or fields[-1] not in (('true', 'false') if case == 'finite' else ('false',)):
                raise ValueError('protocol case mismatch')
            rows.append(dict(arm=arm, case=case, status=int(fields[3]), protocol=fields[4],
                             effects=int(fields[5]), reused=fields[6]=='true', close=fields[7]=='true',
                             early=fields[8]=='true'))
        require('PROTOCOL-CLEAN '+arm)
        if not re.fullmatch(r'--- PASS: TestProtocolComparison \([0-9]+\.[0-9]+s\)', next(events, '')):
            raise ValueError('missing protocol test completion')
        require('PASS')
    decisions = []
    if identity:
        require('SENDER-ALIAS', 'active')
        require('=== RUN   TestStockClientIdentity')
        for label, status, effects in (('default',200,1), ('tuple',452,0), ('address',451,0), ('recovery',200,1)):
            require('PROTOCOL-IDENTITY', label, str(status), str(effects))
            decisions.append(dict(case=label, status=status, effects=effects))
        if not re.fullmatch(r'--- PASS: TestStockClientIdentity \([0-9]+\.[0-9]+s\)', next(events, '')):
            raise ValueError('missing identity test completion')
        require('PASS')
        require('SENDER-ALIAS', 'restored')
    minimum = 6 + len(decisions)
    counters = {}
    for label in ('allow', 'deny'):
        fields = take()
        if (fields[:3] != ['SENDER-COUNTER', 'protected', 'aegvium-sender-'+label]
                or len(fields) != 11 or not all(re.fullmatch('[0-9]+', x) for x in fields[3:])):
            raise ValueError('invalid protocol counters')
        values = list(map(int, fields[3:]))
        _, packets, size, pin, bin_, pout, bout, states = values
        if (pin+pout != packets or bin_+bout != size
                or (label == 'allow' and (states < minimum or packets < minimum or not size or not values[0]))
                or (label == 'deny' and (packets or size or states))):
            raise ValueError('unexpected protected sender activity')
        counters[label] = values
    daemon = take()
    if len(daemon) != 3 or daemon[:2] != ['SENDER-DAEMON','protected'] or not SHA.fullmatch(daemon[2]):
        raise ValueError('invalid daemon receipt')
    require('SENDER-STOP', 'protected', 'verified')
    for view in VIEWS:
        require('SENDER-RESTORE', view, pre['before_views'][view])
    require('SENDER', 'pf-restored', 'verified')
    require('SENDER', 'cleanup', 'verified')
    if next(events, None) is not None:
        raise ValueError('extra protocol evidence')
    return {'admitted': True, 'identity': decisions, 'rows': rows, 'counters': counters, 'daemon_sha256': daemon[2],
            'restored_views': pre['before_views'], 'cleanup': 'verified'}


def guest_run(guest, work, controls, binary, prepared, sender, *, identity=False):
    hashes = dict(prepared['hashes'], connector=binary)
    hashes.update({k:controls['receipts'][k] for k in ('engine','program','checker','relayd')})
    if not prepared['preflight']['admitted'] or not all(SHA.fullmatch(v) for v in hashes.values()):
        raise ValueError('unverified protocol inputs')
    script = sender.script(hashes, prepared['relay_uid'])
    log = work/'protocol-comparison.log'
    with log.open('wb') as output:
        stage = 'identity' if identity else 'protocol'
        reply = guest.call('AEGVIUM_SENDER_STAGE='+stage+' sh -s', data=script, seconds=240, output=output)
    result = {'admitted':False, 'hashes':hashes, 'log_sha256':hashlib.sha256(log.read_bytes()).hexdigest(),
              'supervisor_exit':reply.returncode}
    if not reply.returncode:
        try:
            result.update(admit(log.read_text(), hashes, prepared, identity=identity))
        except ValueError as error:
            result['error'] = str(error)
    return result
