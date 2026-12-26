# SPDX-License-Identifier: BSD-3-Clause
"""Check host Make wiring without running a product, native lab or network task."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class HostEntry(unittest.TestCase):
    def test_each_host_suite_has_its_own_window(self):
        names = []
        for line in (ROOT / "Makefile").read_text().splitlines():
            if not line.startswith("\t") or " -c -o " in line:
                continue
            if not re.search(r"go\.sh test | -m unittest |\.py --check$|\.tools/build/go-smoke$", line):
                continue
            match = re.search(r"python3 -B (?:\.\./\.\./)?tools/run_retained\.py (\S+) -- ", line)
            self.assertIsNotNone(match, line)
            names.append(match[1])
        self.assertIn("python-tools", names)
        self.assertIn("go-check", names)
        self.assertEqual(len(set(names)), len(names))

    def test_make_test_holds_failure_before_any_later_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            root, home = base / "checkout", base / "home"
            home.mkdir(mode=0o700)
            (root / "tools/tests").mkdir(parents=True)
            (root / ".tools/venv/bin").mkdir(parents=True)
            (root / ".tools/venv/bin/python3").symlink_to(sys.executable)
            for name in ("Makefile", "retention.toml", "tools/retention.py",
                         "tools/run_retained.py", "tools/storage_guard.py", "tools/storage_preflight.py"):
                shutil.copyfile(ROOT / name, root / name)
            (root / "tools/tests/test_example.py").write_text(
                'import unittest\nclass Example(unittest.TestCase):\n'
                '    def test_example(self): self.fail("synthetic failure")\n')
            env = dict(os.environ, HOME=str(home), PYTHONDONTWRITEBYTECODE="1")
            for key in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEFILES"):
                env.pop(key, None)
            result = subprocess.run(["make", "test"], cwd=root, env=env,
                                    capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"synthetic failure", result.stderr)
            ledger, = home.rglob("cycles.json")
            report, = json.loads(ledger.read_bytes())["state"]["reports"]
            self.assertEqual((report["suite"], report["exit_code"], report["hold"]),
                             ("python-tools", 1, True))
