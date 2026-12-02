# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the rc.d callbacks without rc.subr or any installed owner."""
from pathlib import Path
import subprocess
import sys
import unittest

RC = Path(__file__).resolve().parents[2] / 'packaging/openbsd/aegvium.rc'


class ServiceCallbackTests(unittest.TestCase):
    def callbacks(self, script):
        source = RC.read_text()
        functions = source[source.index('owner_running()'):source.index('[[ $# == 1 ]]')]
        # OpenBSD ksh and Bash both implement the rc.d subset used here.
        shell = '/bin/ksh' if sys.platform.startswith('openbsd') else 'bash'
        return subprocess.run([shell, '-c', functions + script], check=False).returncode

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
