# SPDX-License-Identifier: BSD-3-Clause
import importlib.util
import io
from pathlib import Path
import sys
import tarfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

PROFILE = Path(__file__).resolve().parents[2] / "packaging/openbsd/bootweave_profile.py"
spec = importlib.util.spec_from_file_location("bootweave_profile", PROFILE)
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)


class BundledSiteTests(unittest.TestCase):
    def test_serialize_only_validated_instance_members(self):
        instance = {name: b"x" for name in profile.FIXED}
        instance["frontend-mode"] = b"bundled\n"
        for role in ("backend", "client"):
            instance["roles/" + role + "-" + "a" * 64 + ".der"] = b"x"
        names = set(instance)

        def assemble(packages, expected, authority, **options):
            self.assertEqual(options["setup"], dict(package=profile.PRODUCT,
                             path=profile.COMMISSION, arguments=[], sha256="a" * 64))
            self.assertEqual(options["root_package"], profile.PRODUCT)
            self.assertEqual(authority, {profile.PRODUCT: "consumer"})
            instance["unexpected"] = b"x"
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w:gz"):
                pass
            return stream.getvalue(), {}

        with patch.dict(sys.modules, {"tools.stock_site": SimpleNamespace(site_set=assemble)}):
            data = profile.bundled_site({profile.PRODUCT: b"pkg"}, {}, consumer_key=("fixture",), commission_sha256="a" * 64,
                                        instance=instance)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            self.assertEqual(set(archive.getnames()), set(profile.DIRECTORIES) |
                             {profile.PREFIX + "/" + name for name in names})
            for entry in archive:
                self.assertEqual((entry.uid, entry.gid), (0, 0))
                self.assertEqual(entry.mode, 0o700 if entry.isdir() else 0o400)
        with self.assertRaises(ValueError):
            profile.bundled_inputs(instance)

    def test_offline_package_selection_is_explicit_and_exclusive(self):
        instance = {name: b"x" for name in profile.FIXED}
        instance["frontend-mode"] = b"bundled\n"
        for role in ("backend", "client"):
            instance["roles/" + role + "-" + "a" * 64 + ".der"] = b"x"

        def assemble(packages, expected, authority, **options):
            self.assertEqual(options["root_package"], profile.OFFLINE_PRODUCT)
            self.assertEqual(options["setup"]["package"], profile.OFFLINE_PRODUCT)
            self.assertEqual(authority[profile.OFFLINE_PRODUCT], "consumer")
            raise RuntimeError("offline selected")

        with patch.dict(sys.modules, {"tools.stock_site": SimpleNamespace(site_set=assemble)}):
            def site(names, offline):
                return profile.bundled_site(dict.fromkeys(names, b"pkg"), {}, consumer_key=("fixture",),
                                            commission_sha256="a" * 64, instance=instance, offline33=offline)
            with self.assertRaisesRegex(RuntimeError, "offline selected"):
                site([profile.OFFLINE_PRODUCT], True)
            for names, offline in (([profile.PRODUCT], True), ([profile.OFFLINE_PRODUCT], False),
                                   ([profile.OFFLINE_PRODUCT, profile.PRODUCT], True), ([], True)):
                with self.assertRaises(ValueError):
                    site(names, offline)
