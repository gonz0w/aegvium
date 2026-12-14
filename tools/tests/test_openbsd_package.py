# SPDX-License-Identifier: BSD-3-Clause
"""Pure source inventory controls; never invokes make/pkg_create/native code."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class OpenBSDPackageTests(unittest.TestCase):
    def test_incorporated_material_has_one_scoped_grant(self):
        grant = (ROOT / 'internal/frontendowner/LICENSE.Vectivium').read_text()
        self.assertIn('e28959892903225887d855677c307712a59ce071', grant)
        self.assertIn('The grant covers these incorporated portions', grant)
        self.assertIn('BSD 3-Clause License', grant)
        self.assertEqual(grant.split('All rights reserved.', 1)[1],
                         (ROOT / 'LICENSE').read_text().split('All rights reserved.', 1)[1])
        for package in ('frontendclient', 'frontendconfig', 'frontendowner', 'localcontrol'):
            directory = ROOT / 'internal' / package
            self.assertEqual((directory / 'LICENSE.Vectivium').read_text(), grant)
            for source in directory.glob('*.go'):
                self.assertNotIn('No public relicensing is made.', source.read_text())
        self.assertEqual((ROOT / 'internal/localcontrol/LICENSE.x-sys').read_bytes(),
                         (ROOT / 'internal/frontendowner/LICENSE.x-sys').read_bytes())

    def test_toolchain_and_packaged_module_notices_match_product(self):
        version = (ROOT / '.go-version').read_text().strip()
        module = (ROOT / 'go.mod').read_text().splitlines()
        self.assertIn('go ' + version, module)
        pins = json.loads((ROOT / 'tools/research-pins.json').read_text())['go']
        self.assertEqual(pins['version'], version)
        for platform, pin in pins['artifacts'].items():
            self.assertTrue(pin['url'].endswith(
                f"/go{version}.{platform.replace('_', '-')}.tar.gz"))
        native = json.loads((ROOT / 'tools/openbsd-verification-pins.json').read_text())
        self.assertEqual(native['go']['archive'], f"go{version}.openbsd-arm64.tar.gz")
        recipe = (ROOT / 'packaging/openbsd/Makefile').read_text()
        plist = (ROOT / 'packaging/openbsd/PLIST').read_text().splitlines()
        for name in ('net', 'sync', 'sys', 'text'):
            path = 'golang.org/x/' + name
            versions = [line.split()[1] for line in module if line.strip().startswith(path + ' ')]
            self.assertEqual(len(versions), 1)
            for notice in ('LICENSE', 'PATENTS'):
                self.assertIn(f'/{path}@{versions[0]}/{notice}', recipe)
                self.assertIn(f'share/doc/aegvium/licenses/x-{name}-{versions[0]}.{notice}', plist)

    def test_package_assets_exclude_per_instance_authority(self):
        lines = (ROOT / 'packaging/openbsd/PLIST').read_text().splitlines()
        files = [line for line in lines if line and not line.startswith('@')]
        self.assertEqual(files, [
            'libexec/aegvium/inspector', 'libexec/aegvium/supervisor',
            'libexec/aegvium/frontend-owner', 'libexec/aegvium/commission',
            'libexec/aegvium/service',
            'share/aegvium/package.images', 'share/doc/aegvium/LICENSE',
            'share/doc/aegvium/LICENSE.Vectivium', 'share/doc/aegvium/LICENSE.x-sys'] +
            ['share/doc/aegvium/licenses/' + name for name in (
                'Go.LICENSE',
                'Go.PATENTS',
                'Go-vendor-x-crypto.LICENSE',
                'Go-vendor-x-crypto.PATENTS',
                'Go-vendor-x-net.LICENSE',
                'Go-vendor-x-net.PATENTS',
                'Go-vendor-x-sys.LICENSE',
                'Go-vendor-x-sys.PATENTS',
                'Go-vendor-x-text.LICENSE',
                'Go-vendor-x-text.PATENTS',
                'coraza-coreruleset-v4.25.0.LICENSE',
                'coraza-coreruleset-v4.25.0.rules-LICENSE',
                'coraza-v3.8.1.LICENSE',
                'libinjection-go-v0.3.3.LICENSE',
                'go-json-v0.10.5.LICENSE',
                'go-yaml-v1.19.2.LICENSE',
                'makeplural-a5f48d94d976.LICENSE',
                'messageformat-dfe49f1eb092.LICENSE',
                'go-i18n-v0.1.4.LICENSE',
                'jsonschema-v0.4.6.LICENSE',
                'aho-corasick-463d218d4745.LICENSE',
                'gjson-v1.18.0.LICENSE',
                'match-v1.1.1.LICENSE',
                'pretty-v1.2.1.LICENSE',
                'ocsf-schema-golang-v1.0.3.LICENSE',
                'x-net-v0.64.0.LICENSE',
                'x-net-v0.64.0.PATENTS',
                'x-sync-v0.25.0.LICENSE',
                'x-sync-v0.25.0.PATENTS',
                'x-sys-v0.50.0.LICENSE',
                'x-sys-v0.50.0.PATENTS',
                'x-text-v0.44.0.LICENSE',
                'x-text-v0.44.0.PATENTS',
                'protobuf-v1.36.11.LICENSE',
                'protobuf-v1.36.11.PATENTS',
                'binaryregexp-v0.2.0.LICENSE',
            )])
        self.assertEqual([line for line in lines if line.startswith('@rcscript')], ['@rcscript /etc/rc.d/aegvium'])
        self.assertFalse(any(line.startswith(('@exec', '@unexec', '@newuser', '@newgroup')) for line in lines))
        self.assertFalse(any('/etc/' in line or '/var/db/' in line for line in files))

    def test_grant_bound_commission_and_offline_native_recipe(self):
        recipe = (ROOT / 'packaging/openbsd/Makefile').read_text()
        for required in ('GOTOOLCHAIN=local', 'GOPROXY=off', 'GOSUMDB=off',
                         'GOFLAGS=\'\'', '-mod=readonly', 'test "$$(uname -r)" = 8.0',
                         'HAPROXY_PACKAGE= haproxy-3.2.25',
                         "-P 'net/haproxy:=:${HAPROXY_PACKAGE}'",
                         '-A "$$(uname -m)"', "'${WORK}/${PACKAGE}.tgz'", '-B', '-p /usr/local'):
            self.assertIn(required, recipe)
        self.assertLess(recipe.index("pkg_info -e '${HAPROXY_PACKAGE}'"),
                        recipe.index("mkdir '${WORK}'"))
        for guard in (
                '{ [ "$$#" -eq 1 ] && [ -f "$$1" ] && [ ! -L "$$1" ]; } || exit 77;',
                '{ [ -n "$$major" ] && [ -n "$$minor" ] && [ "$$major" != "$$version" ]; } || exit 77;',
                '{ [ "$$size" -ge 1 ] && [ "$$size" -le "$$limit" ]; } || exit 77;'):
            self.assertIn(guard, recipe)
        self.assertIn('go env GOROOT', recipe)
        self.assertIn('go env GOMODCACHE', recipe)
        self.assertIn('/src/vendor/golang.org/x/crypto/PATENTS', recipe)
        self.assertIn('/github.com/corazawaf/coraza-coreruleset/v4@v4.25.0/rules/LICENSE', recipe)
        self.assertIn('/golang.org/x/sys@v0.50.0/PATENTS', recipe)
        entry = (ROOT / 'cmd/aegvium-commission/source_openbsd.go').read_text()
        self.assertIn('len(os.Args) != 1', entry)
        self.assertIn('commissionplace.RunProduction()', entry)
        native = (ROOT / 'internal/commissionplace/production_openbsd.go').read_text()
        self.assertIn("${COMMISSION_BUILD_ENV} go build", recipe)
        acquire = native.index("grant, err := acquireInstallerGrant()")
        bind = native.index("syscall.Fchdir(grant.target)", acquire)
        root = native.index('os.OpenRoot(".")', bind)
        place_inputs = native.index("placeProduction(root, grant)", root)
        close = native.index("root.Close()", place_inputs)
        self.assertLess(close, native.index("return grant.complete()", close))
        self.assertNotIn('os.OpenRoot("/")', native)
        self.assertIn("if !grant.current() || makeDirectory(", native)
        self.assertIn('readRoleMaterials(root, dirs, descriptor)', native)
        prepare = native.index('prepareFrontend(root, dirs, descriptor, mode, true)')
        account = native.index('checkFrontendAccount(root)', prepare)
        first_write = native.index('makeDirectory(root, dirs, "var/db/aegvium", 0700)')
        place = native.index('placePreparedFrontend(root, dirs, descriptor, frontend)')
        self.assertLess(prepare, account)
        self.assertLess(account, first_write)
        self.assertLess(native.index('dedicatedAccount(root)', first_write), place)
        self.assertNotIn('installBytes(root, dirs, "usr/local/libexec', native)

    def test_disposable_activation_is_separate_from_the_regular_package(self):
        recipe = (ROOT / "packaging/openbsd/Makefile").read_text()
        self.assertIn("EXTRA_TAGS=\nEXTRA_CFLAGS=\n.if make(offline33-package)", recipe)
        self.assertIn("PACKAGE= aegvium-offline-0.0.0", recipe)
        self.assertEqual(recipe.count("${EXTRA_TAGS}"), 4)
        self.assertIn("-DAEG_INSPECTOR_SOURCE ${EXTRA_CFLAGS}", recipe)
        for name, gate, enabled in (("disabled", "!aegvium_offline33 || !openbsd || !amd64", "false"),
                                    ("enabled", "openbsd && amd64 && aegvium_offline33", "true")):
            source = (ROOT / f"internal/offline33/{name}.go").read_text()
            self.assertTrue(source.startswith("//go:build " + gate + "\n"))
            self.assertIn("const Enabled = " + enabled, source)
        main = (ROOT / "cmd/aegvium-supervisor/main.c").read_text()
        self.assertLess(main.index("!aeg_supervisor_source_permitted()"), main.index("aeg_service_prepare()"))
        self.assertIn("getifaddrs(&list)", main)
        self.assertIn("return allowed && loopback", main)

    def test_inspector_binds_before_reporting_startup(self):
        startup = (ROOT / 'internal/inspectorstartup/run_openbsd.go').read_text()
        order = ['if !requestctx.SourceNetworkPermitted()', 'PrepareInspectorSource()',
                 'PrepareInspectorEngineSource(', 'PrepareNetworkSource()',
                 'ConfirmPreparedSource()', 'ClaimControlSource()', 'ServeDataSource(']
        positions = [startup.index(step) for step in order]
        self.assertEqual(positions, sorted(positions))
        network = (ROOT / 'internal/requestctx/network_source_openbsd.go').read_text()
        self.assertIn('func SourceNetworkPermitted() bool { return offline33.Enabled }', network)

    def test_service_source_keeps_pending_stop_and_guarded_restart(self):
        client = (ROOT / 'internal/localcontrol/client_openbsd.go').read_text()
        self.assertIn('const nativeServicePermitted = offline33.Enabled', client)
        rc = (ROOT / 'packaging/openbsd/aegvium.rc').read_text()
        self.assertIn('"${control}" stop-all', rc)
        self.assertIn('prepare-successor-before "${epoch}"', rc)
        self.assertIn('restart) rc_restart', rc)
        self.assertIn('reload) exit 1', rc)
        self.assertIn('stop) rc_stop ;;', rc)
        self.assertNotIn('start|stop|check) rc_cmd', rc)
        self.assertNotIn('pkill', rc)
        self.assertNotIn('pgrep', rc)
        self.assertNotIn('kill ', rc)
        placement = (ROOT / 'internal/commissionplace/frontend_openbsd.go').read_text()
        self.assertIn('frontend-mode', placement)
        closure = (ROOT / 'internal/commissionplace/extension_openbsd.go').read_text()
        self.assertIn('service_control.c', closure)
        self.assertIn('service_control.h', closure)


if __name__ == '__main__':
    unittest.main()
