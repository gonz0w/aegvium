// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func stage(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	plist, err := os.ReadFile("../../packaging/openbsd/PLIST")
	must(t, err)
	images := "AEGBIN1\n"
	for _, n := range []string{"inspector", "supervisor", "frontend-owner"} {
		images += fmt.Sprintf("%s %d %x\n", n, len(n), sha256.Sum256([]byte(n)))
	}
	for _, s := range strings.Split(string(plist), "\n") {
		if s == "" || strings.HasPrefix(s, "@") {
			continue
		}
		name := "usr/local/" + s
		content := []byte(filepath.Base(s))
		switch s {
		case "share/doc/aegvium/LICENSE":
			content, err = os.ReadFile("../../LICENSE")
		case "share/doc/aegvium/LICENSE.Vectivium", "share/doc/aegvium/LICENSE.x-sys":
			content, err = os.ReadFile("../../internal/frontendowner/" + filepath.Base(s))
		}
		must(t, err)
		mode := os.FileMode(0444)
		if strings.HasPrefix(s, "libexec/") {
			mode = 0555
		}
		if s == "share/aegvium/package.images" {
			content = []byte(images)
		}
		write(t, root, name, content, mode)
	}
	rc, err := os.ReadFile("../../packaging/openbsd/aegvium.rc")
	must(t, err)
	write(t, root, "etc/rc.d/aegvium", rc, 0555)
	return root
}

func write(t *testing.T, root, name string, data []byte, mode os.FileMode) {
	t.Helper()
	file := filepath.Join(root, name)
	must(t, os.MkdirAll(filepath.Dir(file), 0755))
	must(t, os.Chmod(filepath.Dir(file), 0755))
	must(t, os.WriteFile(file, data, mode))
	must(t, os.Chmod(file, mode))
}

func TestCompare(t *testing.T) {
	a, b := stage(t), stage(t)
	digest, count, err := compare("../../packaging/openbsd", a, b)
	must(t, err)
	if count != 46 || len(digest) != 64 {
		t.Fatalf("unexpected result %d %s", count, digest)
	}
	reverse, _, err := compare("../../packaging/openbsd", b, a)
	must(t, err)
	if digest != reverse {
		t.Fatal("unstable digest")
	}
	if _, _, err = compare("../../packaging/openbsd", a, a); err == nil {
		t.Fatal("same directory accepted")
	}
}

func TestRefuseDrift(t *testing.T) {
	const bin = "usr/local/libexec/aegvium/"
	const docs = "usr/local/share/doc/aegvium/"
	for _, tc := range []struct {
		op, path string
		both     bool
	}{
		{"change", bin + "service", false}, {"change", bin + "commission", false},
		{"change", docs + "LICENSE", false},
		{"change", docs + "LICENSE", true},
		{"change", docs + "LICENSE.Vectivium", true},
		{"change", docs + "LICENSE.x-sys", true}, {"change", "etc/rc.d/aegvium", true},
		{"change", bin + "inspector", true}, {"change", "usr/local/share/aegvium/package.images", true},
		{"missing", docs + "licenses/Go.LICENSE", true}, {"extra", "unlisted", true},
		{"permissions", bin + "supervisor", true}, {"permissions", docs, true},
		{"symlink", bin + "service", true}, {"hardlink", bin + "service", true},
	} {
		t.Run(tc.op+"/"+tc.path, func(t *testing.T) {
			a, b := stage(t), stage(t)
			for _, root := range []string{b, a} {
				name := filepath.Join(root, tc.path)
				switch tc.op {
				case "missing":
					must(t, os.Remove(name))
				case "extra":
					write(t, root, tc.path, []byte("extra"), 0444)
				case "permissions":
					must(t, os.Chmod(name, 0700))
				case "change":
					info, err := os.Stat(name)
					must(t, err)
					must(t, os.Remove(name))
					write(t, root, tc.path, []byte("drift"), info.Mode())
				case "symlink", "hardlink":
					must(t, os.Remove(name))
					link := os.Link
					if tc.op == "symlink" {
						link = os.Symlink
					}
					must(t, link(filepath.Join(root, bin+"commission"), name))
				}
				if !tc.both {
					break
				}
			}
			if _, _, err := compare("../../packaging/openbsd", a, b); err == nil {
				t.Fatal("invalid pair accepted")
			}
		})
	}
}

func TestRecipeDrift(t *testing.T) {
	plist, err := os.ReadFile("../../packaging/openbsd/PLIST")
	must(t, err)
	for _, change := range []string{
		strings.TrimPrefix(string(plist), "@owner root\n"),
		strings.Replace(string(plist), "@group wheel", "@group other", 1),
		string(plist) + "share/doc/aegvium/LICENSE\n",
		string(plist) + "@unknown directive\n",
		string(plist) + "../extra\n",
		strings.Replace(string(plist), "@mode 0555", "@mode 0755", 1),
	} {
		if _, err := inventory([]byte(change)); err == nil {
			t.Fatal("invalid PLIST accepted")
		}
	}
}

func TestDigestBindsService(t *testing.T) {
	a, b := stage(t), stage(t)
	before, _, err := compare("../../packaging/openbsd", a, b)
	must(t, err)
	for _, root := range []string{a, b} {
		name := binDir + "service"
		must(t, os.Remove(filepath.Join(root, name)))
		write(t, root, name, []byte("changed"), 0555)
	}
	after, _, err := compare("../../packaging/openbsd", a, b)
	must(t, err)
	if before == after {
		t.Fatal("service change did not affect digest")
	}
}
