// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gonz0w/aegvium/internal/commission"
)

// Exact pkg_create profile observed on the two OpenBSD 8.0 amd64 builders.
// Dependency or ABI changes need a new reviewed profile.
const packagePrefix = "@name aegvium-0.0.0\n@comment pkgpath=local/aegvium ftp=no\n@arch amd64\n+DESC\n"
const dependencies = "@depend net/haproxy:=:haproxy-3.2.25\n@wantlib c.104.0\n@wantlib pthread.28.1\n@cwd /usr/local\n"
const archiveLimit = 128 << 20

// Both files must be static local build outputs. Bound the bytes hashed
// even if a file grows after the initial size check.
func openArchive(name string) (*os.File, int64, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > archiveLimit {
		return nil, 0, errors.New("expected a bounded regular archive")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, 0, errors.New("cannot open archive")
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) || info.Size() != st.Size() {
		f.Close()
		return nil, 0, errors.New("archive changed")
	}
	return f, info.Size(), nil
}

// OpenBSD adds a long gzip comment. Check that this is the only edit by
// hashing the original header and compressed bytes without that field.
// The comment is opaque. Authenticate it separately with native tools.
func compareSigningOutput(name, unsignedHash string) (string, error) {
	f, size, err := openArchive(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	actual := sha256.New()
	raw := &io.LimitedReader{R: f, N: size + 1}
	r := bufio.NewReaderSize(io.TeeReader(raw, actual), 64<<10)
	var header [10]byte
	if _, err := io.ReadFull(r, header[:]); err != nil || header[3] != 0x10 {
		return "", errors.New("expected only the gzip comment flag")
	}
	comment, err := r.ReadSlice(0)
	if err != nil || len(comment) < 2 {
		return "", errors.New("invalid signing comment length")
	}
	header[3] = 0
	original := sha256.New()
	original.Write(header[:])
	if _, err := io.Copy(original, r); err != nil || raw.N != 1 || fmt.Sprintf("%x", original.Sum(nil)) != unsignedHash {
		return "", errors.New("signing output differs outside the comment")
	}
	return fmt.Sprintf("%x", actual.Sum(nil)), nil
}

func verifyArchive(recipe, name, expected string) (string, int, error) {
	f, size, err := openArchive(name)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	raw := &io.LimitedReader{R: f, N: size + 1}
	h := sha256.New()
	compressed := bufio.NewReader(io.TeeReader(raw, h))
	if prefix, err := compressed.Peek(4); err != nil || prefix[3] != 0 {
		return "", 0, errors.New("expected the original pkg_create gzip header")
	}
	z, err := gzip.NewReader(compressed)
	if err != nil {
		return "", 0, errors.New("invalid gzip header")
	}
	defer z.Close()
	z.Multistream(false)
	plain := &io.LimitedReader{R: z, N: archiveLimit}
	pkg := packageReader{tar: tar.NewReader(plain)}
	digest, count, err := pkg.payload(recipe)
	if err != nil {
		return "", 0, err
	}
	// tar.Reader permits missing terminators. Require two complete end blocks,
	// one gzip stream with verified trailer, and no extra bytes on either side.
	if _, err := pkg.tar.Next(); err != io.EOF || archiveLimit-plain.N != pkg.bytes+1024 || plain.N == 0 {
		return "", 0, errors.New("unexpected tar ending")
	}
	var extra [1]byte
	if n, err := io.ReadFull(plain, extra[:]); n != 0 || err != io.EOF {
		return "", 0, errors.New("invalid gzip trailer or extra tar data")
	}
	if _, err := compressed.ReadByte(); err != io.EOF || raw.N != 1 {
		return "", 0, errors.New("unexpected compressed archive length")
	}
	if digest != expected {
		return "", 0, errors.New("archive does not match staged payload")
	}
	return fmt.Sprintf("%x", h.Sum(nil)), count, nil
}

type packageReader struct {
	tar   *tar.Reader
	bytes int64
}

func (p *packageReader) member(name string, mode, limit int64, dst io.Writer) (record, error) {
	hdr, err := p.tar.Next()
	// The recipe has exactly one absolute path. It is compared as text only.
	if err == tar.ErrInsecurePath && name == "/"+rcPath {
		err = nil
	}
	if err != nil || hdr.Name != name || hdr.Format != tar.FormatUSTAR || hdr.Typeflag != tar.TypeReg ||
		hdr.Linkname != "" || hdr.Uid != 0 || hdr.Gid != 0 || hdr.Uname != "root" || hdr.Gname != "wheel" ||
		hdr.Mode != mode || hdr.Size < 1 || hdr.Size > limit {
		return record{}, fmt.Errorf("unexpected archive member or metadata at %s", name)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, dst), p.tar)
	if err != nil || n != hdr.Size {
		return record{}, fmt.Errorf("cannot read %s", name)
	}
	p.bytes += 512 + (n+511)/512*512
	return record{n, [sha256.Size]byte(h.Sum(nil))}, nil
}

func attributes(r record) string {
	return fmt.Sprintf("@sha %s\n@size %d\n", base64.StdEncoding.EncodeToString(r.hash[:]), r.size)
}

func (p *packageReader) payload(recipe string) (string, int, error) {
	plist, err := os.ReadFile(filepath.Join(recipe, "PLIST"))
	if err != nil {
		return "", 0, errors.New("cannot read PLIST")
	}
	modes, err := inventory(plist)
	if err != nil {
		return "", 0, err
	}
	descr, err := os.ReadFile(filepath.Join(recipe, "DESCR"))
	if err != nil {
		return "", 0, errors.New("cannot read DESCR")
	}
	var contents, description bytes.Buffer
	if _, err := p.member("+CONTENTS", 0444, 64<<10, &contents); err != nil {
		return "", 0, err
	}
	desc, err := p.member("+DESC", 0444, 16<<10, &description)
	if err != nil || description.String() != "Standalone WAF source candidate\n"+string(descr) {
		return "", 0, errors.New("unexpected package description")
	}
	rest, ok := strings.CutPrefix(contents.String(), packagePrefix+attributes(desc)+dependencies)
	if !ok {
		return "", 0, errors.New("unexpected package identity or dependencies")
	}
	files := map[string]record{}
	for line := range strings.Lines(string(plist)) {
		label := strings.TrimSuffix(line, "\n")
		if dir, ok := strings.CutPrefix(label, "@dir "); ok {
			label = dir + "/"
		}
		rest, ok = strings.CutPrefix(rest, label+"\n")
		if !ok {
			return "", 0, errors.New("package contents differ from PLIST")
		}
		if strings.HasSuffix(label, "/") || strings.HasPrefix(label, "@") && label != "@rcscript /"+rcPath {
			continue
		}
		name, path := label, "usr/local/"+label
		if label == "@rcscript /"+rcPath {
			name, path = "/"+rcPath, rcPath
		}
		// OpenBSD stores the regular-file type bits on payload members.
		item, err := p.member(name, 0100000|int64(modes[path]), commission.MaxImageBytes, io.Discard)
		if err != nil {
			return "", 0, err
		}
		rest, ok = strings.CutPrefix(rest, attributes(item)+"@ts ")
		if !ok {
			return "", 0, errors.New("invalid package file attributes")
		}
		stamp, tail, found := strings.Cut(rest, "\n")
		ts, err := strconv.ParseUint(stamp, 10, 63)
		if !found || err != nil || strconv.FormatUint(ts, 10) != stamp {
			return "", 0, errors.New("invalid package timestamp")
		}
		files[path] = item
		rest = tail
	}
	if rest != "" {
		return "", 0, errors.New("unexpected package directives")
	}
	if err := checkNotices(recipe, files); err != nil {
		return "", 0, err
	}
	return payloadDigest(plist, modes, files), len(files), nil
}
