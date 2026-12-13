# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the rc.d callbacks without rc.subr or any installed owner."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

RC = Path(__file__).resolve().parents[2] / 'packaging/openbsd/aegvium.rc'


class ServiceCallbackTests(unittest.TestCase):
    def callbacks(self, script, cwd=None):
        source = RC.read_text()
        functions = source[source.index('owner_running()'):source.index('[[ $# == 1 ]]')]
        # OpenBSD ksh and Bash both implement the rc.d subset used here.
        shell = '/bin/ksh' if sys.platform.startswith('openbsd') else 'bash'
        return subprocess.run([shell, '-c', functions + script], cwd=cwd, timeout=20, check=False).returncode

    def test_status_requires_successful_helper(self):
        for code in (0, 1, 77):
            with self.subTest(code=code):
                result = self.callbacks(f'''
control=answer
answer() {{ echo "AGCTL1 $1 owned-running qualified=0"; return {code}; }}
owner_running inspector
''')
                self.assertEqual(result, 0 if code == 0 else 1)

    def test_inspector_must_still_run_after_frontend_start(self):
        for running in (True, False):
            with self.subTest(running=running):
                result = self.callbacks('''
control=answer
daemon=:
frontend=:
frontend_observed=no
wait_owned() { if [[ $1 == frontend ]]; then frontend_observed=yes; fi; }
answer() {
    if [[ $1 == mode ]]; then echo bundled; return 0; fi
    [[ $1 == inspector && $2 == status && $frontend_observed == yes ]] || return 1
    echo "AGCTL1 inspector owned-running qualified=0"
    return ''' + ('0' if running else '1') + '''
}
rc_start
''')
                self.assertEqual(result, 0 if running else 1)

    def test_restart_requires_same_bundled_profile(self):
        for next_mode in ('bundled', 'external', 'unknown'):
            with self.subTest(next_mode=next_mode):
                result = self.callbacks('''
control=answer
frontend=prepare
daemon=:
prepared=no
answer() {
    case "$1" in
    mode) if [[ $prepared == yes ]]; then echo ''' + next_mode + '''; else echo bundled; fi ;;
    stop-all) echo 12345 ;;
    inspector|frontend) echo "AGCTL1 $1 owned-running qualified=0" ;;
    *) return 1 ;;
    esac
}
prepare() {
    [[ $# == 0 ]] && return 0
    [[ $1 == prepare-successor-before && $2 == 12345 ]] || return 1
    prepared=yes
}
wait_owned() { return 0; }
rc_restart
''')
                self.assertEqual(result, 0 if next_mode == 'bundled' else 1)

    def test_restart_stops_before_launch_on_failed_handoff(self):
        for failure in ('submission', 'epoch', 'preparation'):
            with self.subTest(failure=failure):
                result = self.callbacks('''
control=answer
frontend=prepare
daemon=:
failure=''' + failure + '''
answer() {
    case "$1" in
    mode) echo bundled ;;
    stop-all)
        if [[ $failure == epoch ]]; then echo invalid; else echo 12345; fi
        [[ $failure != submission ]] ;;
    *) return 1 ;;
    esac
}
prepare() {
    [[ $failure == preparation && $1 == prepare-successor-before && $2 == 12345 ]] || exit 9
    return 1
}
wait_owned() { exit 10; }
rc_restart
''')
                self.assertEqual(result, 1)

    def test_bundled_start_and_restart_join_both_owners(self):
        # The two shell jobs stand in for the owners. Only the rc callbacks
        # are production code. No installed paths, sockets or PID operations.
        with tempfile.TemporaryDirectory() as work:
            result = self.callbacks('''
control=answer
daemon=inspector_job
frontend=frontend_job
generation=1
trap ': > finish; wait' EXIT
owner_job() {
    # A successor may only run after both original jobs have returned.
    if [[ $generation == 2 ]]; then
        [[ -f joined.1 ]] || return 1
    fi
    : > "$1.$generation"
    remaining=400
    while [[ ! -f stop.$generation && ! -f finish ]]; do
        (( remaining > 0 )) || return 1
        (( remaining -= 1 ))
        sleep 0.02
    done
    : > "$1.done.$generation"
}
inspector_job() { owner_job inspector; }
frontend_job() {
    if [[ $# == 0 ]]; then
        [[ -f inspector.$generation ]] || return 1
        owner_job frontend
        return $?
    fi
    [[ $1 == prepare-successor-before && $2 == 12345 && $generation == 1 ]] || return 1
    # The initial owners outlive their launch shell. Wait for both
    # explicit fixture completions before admitting the next generation.
    local remaining=200
    while [[ ! -f frontend.done.1 || ! -f inspector.done.1 ]]; do
        (( remaining > 0 )) || return 1
        (( remaining -= 1 ))
        sleep 0.02
    done
    : > joined.1
    generation=2
}
answer() {
    case "$1" in
    mode) echo bundled ;;
    stop-all) : > stop.$generation; echo 12345 ;;
    inspector|frontend)
        [[ $2 == status && -f $1.$generation && ! -f stop.$generation ]] || return 1
        echo "AGCTL1 $1 owned-running qualified=0" ;;
    *) return 1 ;;
    esac
}
rc_start && rc_check || exit 2
# rc.subr signals direct children when it retires its startup timer.
# Neither long-lived owner may still be a job of the rc command shell.
jobs -p > direct-jobs
[[ ! -s direct-jobs ]] || exit 8
rc_restart && rc_check || exit 3
[[ $generation == 2 ]] || exit 4
rc_stop && exit 5
wait
[[ -f frontend.done.2 && -f inspector.done.2 ]] || exit 6
rc_check && exit 7
exit 0
''', cwd=work)
            self.assertEqual(result, 0)
