// SPDX-License-Identifier: BSD-3-Clause
// Compare two static OpenBSD staging trees or check an archive against their digest.
// This build tool does not sign, install or execute the staged programs.
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/gonz0w/aegvium/internal/commission"
)

func main() {
	if (len(os.Args) == 4 || len(os.Args) == 5) && os.Args[1] == "-archive" {
		digest, count, err := verifyArchive("packaging/openbsd", os.Args[3], os.Args[2])
		var extra string
		if err == nil && len(os.Args) == 5 {
			var signed string
			signed, err = compareSigningOutput(os.Args[4], digest)
			extra = " signing_output_sha256=" + signed
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "archive check failed:", err)
			os.Exit(1)
		}
		fmt.Printf("archive_files=%d payload_sha256=%s archive_sha256=%s%s\n", count, os.Args[2], digest, extra)
		return
	}
	if len(os.Args) != 3 || os.Args[1] == "-archive" {
		fmt.Fprintln(os.Stderr, "usage: comparepayload FIRST_STAGE SECOND_STAGE | comparepayload -archive PAYLOAD_SHA256 UNSIGNED.tgz [SIGNING_OUTPUT.tgz]")
		os.Exit(2)
	}
	digest, count, err := compare("packaging/openbsd", os.Args[1], os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, "comparison failed:", err)
		os.Exit(1)
	}
	fmt.Printf("staged_files=%d payload_sha256=%s\n", count, digest)
}

const (
	manifest = "usr/local/share/aegvium/package.images"
	rcPath   = "etc/rc.d/aegvium"
	binDir   = "usr/local/libexec/aegvium/"
)

// Only interpret the directives of this repository's reviewed PLIST.
// Parent directories created by install -d are not all package members.
func inventory(plist []byte) (map[string]fs.FileMode, error) {
	modes := map[string]fs.FileMode{}
	body, ok := strings.CutPrefix(string(plist), "@owner root\n@group wheel\n")
	if !ok {
		return nil, errors.New("unexpected package ownership")
	}
	var mode fs.FileMode
	for line := range strings.Lines(body) {
		line = strings.TrimSuffix(line, "\n")
		name, want := "usr/local/"+line, mode
		switch line {
		case "@cwd /usr/local":
			continue
		case "@mode 0755":
			mode = 0755
			continue
		case "@mode 0555":
			mode = 0555
			continue
		case "@mode 0444":
			mode = 0444
			continue
		case "@rcscript /etc/rc.d/aegvium":
			name = rcPath
		default:
			if dir, ok := strings.CutPrefix(line, "@dir "); ok {
				name = "usr/local/" + dir
				want |= fs.ModeDir
			} else if strings.HasPrefix(line, "@") {
				return nil, errors.New("unsupported PLIST directive")
			}
		}
		if !fs.ValidPath(name) || strings.ContainsAny(name, " \t\r") || modes[name] != 0 || mode == 0 {
			return nil, errors.New("invalid or duplicate PLIST entry")
		}
		modes[name] = want
	}
	if modes[manifest] != 0444 || modes[rcPath] != 0555 {
		return nil, errors.New("missing package controls")
	}
	return modes, nil
}

type record struct {
	size int64
	hash [sha256.Size]byte
}

func inspect(root string, modes map[string]fs.FileMode, rc [sha256.Size]byte) (map[string]record, error) {
	files := map[string]record{}
	allowedDirs := map[string]bool{".": true}
	for name := range modes {
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			allowedDirs[dir] = true
		}
	}
	var images bytes.Buffer
	seen := 0
	tree := os.DirFS(root)
	err := fs.WalkDir(tree, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return errors.New("cannot enumerate stage")
		}
		want, listed := modes[name]
		if !listed {
			if entry.IsDir() && allowedDirs[name] {
				return nil
			}
			return errors.New("unexpected stage entry")
		}
		info, err := entry.Info()
		if err != nil || info.Mode() != want {
			return fmt.Errorf("wrong type or permissions for %s", name)
		}
		seen++
		if entry.IsDir() {
			return nil
		}
		limit := commission.MaxImageBytes
		if name == manifest {
			limit = 320
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Nlink != 1 || info.Size() < 1 || info.Size() > limit {
			return fmt.Errorf("invalid size or link count for %s", name)
		}
		file, err := tree.Open(name)
		if err != nil {
			return fmt.Errorf("cannot open %s", name)
		}
		h := sha256.New()
		var dst io.Writer = h
		if name == manifest {
			dst = io.MultiWriter(h, &images)
		}
		n, readErr := io.Copy(dst, io.LimitReader(file, info.Size()+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || n != info.Size() {
			return fmt.Errorf("cannot read %s", name)
		}
		files[name] = record{n, [sha256.Size]byte(h.Sum(nil))}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if seen != len(modes) {
		return nil, errors.New("missing stage member")
	}
	if files[rcPath].hash != rc {
		return nil, errors.New("rc script differs from checkout")
	}
	parsed, err := commission.ParsePackageImages(images.Bytes())
	if err != nil {
		return nil, errors.New("invalid package.images")
	}
	for _, image := range parsed {
		if files[binDir+image.Name] != (record{image.Size, image.Digest}) {
			return nil, fmt.Errorf("package.images mismatch for %s", image.Name)
		}
	}
	return files, nil
}

// Matching builders can still share obsolete redistribution notices.
// Compare the three files supplied by this checkout before accepting a
// stage or an archive, including when a caller has retained an old digest.
func checkNotices(recipe string, files map[string]record) error {
	for _, source := range []string{"LICENSE", "internal/frontendowner/LICENSE.Vectivium", "internal/frontendowner/LICENSE.x-sys"} {
		name := path.Base(source)
		b, err := os.ReadFile(filepath.Join(recipe, "..", "..", source))
		if err != nil || len(b) == 0 {
			return fmt.Errorf("cannot read source notice %s", name)
		}
		if files["usr/local/share/doc/aegvium/"+name] != (record{int64(len(b)), sha256.Sum256(b)}) {
			return fmt.Errorf("packaged notice differs from checkout: %s", name)
		}
	}
	return nil
}

func compare(recipe, first, second string) (string, int, error) {
	first, second = filepath.Clean(first), filepath.Clean(second)
	a, errA := os.Lstat(first)
	b, errB := os.Lstat(second)
	if errA != nil || errB != nil || !a.IsDir() || !b.IsDir() || os.SameFile(a, b) {
		return "", 0, errors.New("supply two distinct stage directories")
	}
	plist, err := os.ReadFile(filepath.Join(recipe, "PLIST"))
	if err != nil {
		return "", 0, errors.New("cannot read PLIST")
	}
	modes, err := inventory(plist)
	if err != nil {
		return "", 0, err
	}
	script, err := os.ReadFile(filepath.Join(recipe, "aegvium.rc"))
	if err != nil {
		return "", 0, errors.New("cannot read source rc script")
	}
	left, err := inspect(first, modes, sha256.Sum256(script))
	if err != nil {
		return "", 0, fmt.Errorf("first stage: %w", err)
	}
	right, err := inspect(second, modes, sha256.Sum256(script))
	if err != nil {
		return "", 0, fmt.Errorf("second stage: %w", err)
	}
	for name, item := range left {
		if item != right[name] {
			return "", 0, fmt.Errorf("staged content differs for %s", name)
		}
	}
	if err := checkNotices(recipe, left); err != nil {
		return "", 0, err
	}
	return payloadDigest(plist, modes, left), len(left), nil
}

func payloadDigest(plist []byte, modes map[string]fs.FileMode, files map[string]record) string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	// The exact PLIST binds directory metadata and intended package ownership.
	h := sha256.New()
	fmt.Fprintf(h, "PLIST %x\n", sha256.Sum256(plist))
	for _, name := range names {
		item := files[name]
		fmt.Fprintf(h, "%s %04o %d %x\n", name, modes[name], item.size, item.hash)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}
