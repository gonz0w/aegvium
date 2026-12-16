// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const recipeDir = "../../packaging/openbsd"

type testMember struct {
	header tar.Header
	body   []byte
}

func member(name string, mode int64, data []byte) testMember {
	return testMember{tar.Header{Name: name, Mode: mode, Uname: "root", Gname: "wheel", Format: tar.FormatUSTAR, Typeflag: tar.TypeReg}, data}
}

func fixture(t *testing.T, root string) []testMember {
	t.Helper()
	read := func(path string) []byte { b, err := os.ReadFile(path); must(t, err); return b }
	meta := func(data []byte) string {
		sum := sha256.Sum256(data)
		return fmt.Sprintf("@sha %s\n@size %d\n", base64.StdEncoding.EncodeToString(sum[:]), len(data))
	}
	desc := append([]byte("Standalone WAF source candidate\n"), read(recipeDir+"/DESCR")...)
	entries := []testMember{member("+CONTENTS", 0444, nil), member("+DESC", 0444, desc)}
	var text strings.Builder
	text.WriteString("@name aegvium-0.0.0\n@comment pkgpath=local/aegvium ftp=no\n@arch amd64\n+DESC\n")
	text.WriteString(meta(desc))
	text.WriteString("@depend net/haproxy:=:haproxy-3.2.25\n@wantlib c.104.0\n@wantlib pthread.28.1\n@cwd /usr/local\n")
	for _, line := range strings.Split(strings.TrimSpace(string(read(recipeDir+"/PLIST"))), "\n") {
		if strings.HasPrefix(line, "@dir ") {
			fmt.Fprintln(&text, strings.TrimPrefix(line, "@dir ")+"/")
			continue
		}
		fmt.Fprintln(&text, line)
		name, path := line, "usr/local/"+line
		if strings.HasPrefix(line, "@rcscript ") {
			name, path = "/etc/rc.d/aegvium", "etc/rc.d/aegvium"
		} else if strings.HasPrefix(line, "@") {
			continue
		}
		full := filepath.Join(root, path)
		data := read(full)
		info, err := os.Stat(full)
		must(t, err)
		entries = append(entries, member(name, 0100000|int64(info.Mode()), data))
		text.WriteString(meta(data) + "@ts 123456\n")
	}
	entries[0].body = []byte(text.String())
	return entries
}

func testTar(t *testing.T, entries []testMember) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, m := range entries {
		m.header.Size = int64(len(m.body))
		must(t, w.WriteHeader(&m.header))
		_, err := w.Write(m.body)
		must(t, err)
	}
	must(t, w.Close())
	return b.Bytes()
}

func compress(t *testing.T, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, err := z.Write(raw)
	must(t, err)
	must(t, z.Close())
	return b.Bytes()
}

func save(t *testing.T, data []byte) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "test.tgz")
	must(t, os.WriteFile(name, data, 0600))
	return name
}

func TestRegularArchive(t *testing.T) {
	root := stage(t)
	expected, count, err := compare(recipeDir, root, stage(t))
	must(t, err)
	entries := fixture(t, root)
	blob := compress(t, testTar(t, entries))
	name := save(t, blob)
	digest, n, err := verifyArchive(recipeDir, name, expected)
	must(t, err)
	if digest != fmt.Sprintf("%x", sha256.Sum256(blob)) || n != count {
		t.Fatal("wrong archive receipt")
	}
	if _, _, err := verifyArchive(recipeDir, name, strings.Repeat("0", 64)); err == nil {
		t.Fatal("accepted wrong staged digest")
	}
	// A changed file with consistent internal hashes must still fail the external binding.
	must(t, os.Remove(filepath.Join(root, "usr/local/share/doc/aegvium/licenses/Go.LICENSE")))
	write(t, root, "usr/local/share/doc/aegvium/licenses/Go.LICENSE", []byte("changed"), 0444)
	altered := compress(t, testTar(t, fixture(t, root)))
	if _, _, err := verifyArchive(recipeDir, save(t, altered), expected); err == nil {
		t.Fatal("accepted changed payload")
	}
	// Timestamp drift between builders changes custody, not the staged digest.
	entries[0].body = bytes.ReplaceAll(entries[0].body, []byte("@ts 123456"), []byte("@ts 654321"))
	other, _, err := verifyArchive(recipeDir, save(t, compress(t, testTar(t, entries))), expected)
	must(t, err)
	if other == digest {
		t.Fatal("lost archive identity")
	}
}

func TestArchiveRejectsOldNotice(t *testing.T) {
	root := stage(t)
	const name = "usr/local/share/doc/aegvium/LICENSE.Vectivium"
	must(t, os.Remove(filepath.Join(root, name)))
	write(t, root, name, []byte("prior notice"), 0444)
	blob := compress(t, testTar(t, fixture(t, root)))
	_, _, err := verifyArchive(recipeDir, save(t, blob), "")
	if err == nil || err.Error() != "packaged notice differs from checkout: LICENSE.Vectivium" {
		t.Fatalf("expected notice check before digest comparison, got %v", err)
	}
}

func TestPackageDrift(t *testing.T) {
	root := stage(t)
	expected, _, err := compare(recipeDir, root, stage(t))
	must(t, err)
	base := fixture(t, root)
	refuse := func(t *testing.T, data []byte) {
		t.Helper()
		if got, n, err := verifyArchive(recipeDir, save(t, data), expected); err == nil || got != "" || n != 0 {
			t.Fatal("invalid package returned a receipt")
		}
	}
	for _, tc := range []struct{ from, to string }{
		{"@name aegvium-", "@name aegvium-offline-"}, {"amd64", "arm64"}, {"haproxy-3.2.25", "haproxy-3.2.26"},
		{"pthread.28.1", "pthread.28.2"}, {"@mode 0555", "@mode 0755"}, {"@ts 123456", "@ts +123456"},
		{"@rcscript ", ""}, {"@size ", "@size 0"}, {"@sha ", "@sha x"}, {"@owner root", "@owner user"},
		{"share/doc/aegvium/", "\n"}, {"@group wheel", "@group wheel\n@extra"},
	} {
		t.Run(tc.from, func(t *testing.T) {
			entries := append([]testMember(nil), base...)
			entries[0].body = bytes.Replace(base[0].body, []byte(tc.from), []byte(tc.to), 1)
			refuse(t, compress(t, testTar(t, entries)))
		})
	}
	for _, kind := range []string{"owner", "group", "mode", "path", "link", "description", "duplicate", "missing", "extra", "checksum", "end", "junk", "stream", "truncated"} {
		t.Run(kind, func(t *testing.T) {
			entries := append([]testMember(nil), base...)
			switch kind {
			case "owner":
				entries[2].header.Uid = 1
			case "group":
				entries[2].header.Gname = "other"
			case "mode":
				entries[2].header.Mode = 0100755
			case "path":
				entries[2].header.Name = "../other"
			case "link":
				entries[2].header.Typeflag = tar.TypeSymlink
				entries[2].header.Linkname = "other"
				entries[2].body = nil
			case "description":
				entries[1].body = []byte("other")
			case "duplicate":
				entries[3] = entries[2]
			case "missing":
				entries = entries[:len(entries)-1]
			case "extra":
				entries = append(entries, entries[2])
			}
			raw := testTar(t, entries)
			if kind == "end" {
				raw = raw[:len(raw)-1024]
			}
			if kind == "junk" {
				raw = append(raw, 0)
			}
			blob := compress(t, raw)
			switch kind {
			case "checksum":
				blob[len(blob)-8] ^= 1
			case "stream":
				blob = append(blob, blob...)
			case "truncated":
				blob = blob[:len(blob)-1]
			}
			refuse(t, blob)
		})
	}
}

func TestSigningComparison(t *testing.T) {
	original := compress(t, []byte("fixed input"))
	digest := fmt.Sprintf("%x", sha256.Sum256(original))
	// Opaque synthetic comment, deliberately larger than Go's gzip string buffer.
	signed := append([]byte(nil), original[:10]...)
	signed[3] = 0x10
	signed = append(signed, bytes.Repeat([]byte("x"), 17000)...)
	signed = append(signed, 0)
	signed = append(signed, original[10:]...)
	got, err := compareSigningOutput(save(t, signed), digest)
	must(t, err)
	if got != fmt.Sprintf("%x", sha256.Sum256(signed)) {
		t.Fatal("wrong signing output digest")
	}
	for _, i := range []int{0, 3, 5, len(signed) - 1} {
		bad := bytes.Clone(signed)
		bad[i] ^= 1
		if _, err := compareSigningOutput(save(t, bad), digest); err == nil {
			t.Fatal("accepted change outside comment")
		}
	}
	for _, data := range [][]byte{
		original, signed[:110],
		append(bytes.Clone(signed[:10]), bytes.Repeat([]byte("x"), 65536)...),
		append(bytes.Clone(signed[:10]), append([]byte{0}, original[10:]...)...),
	} {
		if _, err := compareSigningOutput(save(t, data), digest); err == nil {
			t.Fatal("accepted invalid comment framing")
		}
	}
}

func TestArchiveInputBounds(t *testing.T) {
	dir := t.TempDir()
	large := filepath.Join(dir, "oversize")
	must(t, os.WriteFile(large, nil, 0600))
	must(t, os.Truncate(large, archiveLimit+1))
	link := filepath.Join(dir, "link")
	must(t, os.Symlink(save(t, []byte("data")), link))
	for _, name := range []string{dir, large, link, save(t, nil)} {
		if f, _, err := openArchive(name); err == nil {
			f.Close()
			t.Fatal("accepted invalid archive input")
		}
	}
}
