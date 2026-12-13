//go:build openbsd && aegvium_commission_source

// SPDX-License-Identifier: BSD-3-Clause
package commissionplace

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/gonz0w/aegvium/internal/commission"
)

func packageImages(root *os.Root) ([]commission.PackageImage, []byte, error) {
	raw, err := sourceBytes(root, "usr/local/share/aegvium/package.images", 320, 0444)
	if err != nil {
		return nil, nil, errPlacement
	}
	images, err := commission.ParsePackageImages(raw)
	if err != nil {
		return nil, nil, errPlacement
	}
	for _, image := range images {
		if verifyPackageImage(root, image) != nil {
			return nil, nil, errPlacement
		}
	}
	return images, raw, nil
}

// The installer kernel can have a small data limit. Re-read each executable
// from its held file without retaining the executable in the Go heap.
func verifyPackageImage(root *os.Root, image commission.PackageImage) error {
	name := "usr/local/libexec/aegvium/" + image.Name
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errPlacement
	}
	original, err := f.Stat()
	current := func() bool {
		held, e1 := f.Stat()
		named, e2 := root.Lstat(name)
		return e1 == nil && e2 == nil && placedFile(held, 0555, image.Size, 0) &&
			os.SameFile(original, held) && os.SameFile(held, named)
	}
	valid := err == nil && current()
	buffer := make([]byte, 32*1024)
	for pass := 0; valid && pass < 2; pass++ {
		h := sha256.New()
		n, readErr := io.CopyBuffer(h, io.NewSectionReader(f, 0, image.Size+1), buffer)
		valid = readErr == nil && n == image.Size && bytes.Equal(h.Sum(nil), image.Digest[:]) && current()
	}
	if f.Close() != nil || !valid {
		return errPlacement
	}
	return nil
}

// Runs only inside the actual never-started target under Boot's continuous
// exclusive lifetime. Root and file equality cannot establish that prerequisite.
// No root selector, callback, archive operation, raw command or reset is exposed.
func RunProduction() (result error) {
	if attempted {
		return errPlacement
	}
	attempted = true
	grant, err := acquireInstallerGrant()
	if err != nil {
		return errPlacement
	}
	defer grant.closeTarget()
	defer func() {
		if syscall.Close(installerChannel) != nil {
			result = errPlacement
		}
	}()
	if syscall.Fchdir(grant.target) != nil {
		return errPlacement
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return errPlacement
	}
	err = placeProduction(root, grant)
	closeErr := root.Close()
	if err != nil || closeErr != nil {
		return errPlacement
	}
	return grant.complete()
}

func placeProduction(root *os.Root, grant *installerGrant) error {
	dirs := map[string]*os.File{}
	for _, name := range []string{"var", "var/db", "usr", "usr/local", "usr/local/libexec", "usr/local/libexec/aegvium", "usr/local/share", "usr/local/share/aegvium", "etc", "aegvium.install"} {
		f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if e != nil || !directory(keep(f)) {
			return errPlacement
		}
		named, e := root.Lstat(name)
		held, e2 := f.Stat()
		if e != nil || e2 != nil || !os.SameFile(named, held) || named.Mode()&os.ModeSymlink != 0 ||
			name == "aegvium.install" && held.Mode().Perm() != 0700 {
			return errPlacement
		}
		dirs[name] = f
	}
	images, manifest, err := packageImages(root)
	if err != nil {
		return errPlacement
	}
	descriptor, err := sourceBytes(root, "aegvium.install/pair.snapshot", 8192, 0400)
	if err != nil {
		return errPlacement
	}
	initial, err := commission.InitialFiles(descriptor, images[0].Digest)
	if err != nil {
		return errPlacement
	}
	mode, err := sourceBytes(root, "aegvium.install/frontend-mode", 9, 0400)
	if err != nil {
		return errPlacement
	}
	entries, err := dirs["aegvium.install"].ReadDir(5)
	if err != nil {
		return errPlacement
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !commission.ProductionInputs(names, mode) {
		return errPlacement
	}
	plan, material, err := readRoleMaterials(root, dirs, descriptor)
	if err != nil {
		return errPlacement
	}
	frontend, err := prepareFrontend(root, dirs, descriptor, mode, true)
	if err != nil {
		return errPlacement
	}
	if string(mode) == "bundled\n" && checkFrontendAccount(root) != nil {
		return errPlacement
	}
	// Exclusive creation is a collision check, never a proof of image freshness.
	// No existing namespace/account is repaired or adopted; partial state remains.
	for _, name := range []string{"var/db/aegvium", "etc/aegvium"} {
		if _, err := root.Lstat(name); !os.IsNotExist(err) {
			return errPlacement
		}
	}
	if !grant.current() || makeDirectory(root, dirs, "var/db/aegvium", 0700) != nil {
		return errPlacement
	}
	for _, file := range initial {
		if installBytes(root, dirs, "var/db/aegvium/"+file.Name, file.Data, 0600, 0) != nil {
			return errPlacement
		}
	}
	gid, err := dedicatedAccount(root)
	if err != nil || makeDirectory(root, dirs, "etc/aegvium", 0755) != nil ||
		makeDirectory(root, dirs, "etc/aegvium/inspector", 0755) != nil {
		return errPlacement
	}
	for i, file := range plan {
		if installBytes(root, dirs, "etc/aegvium/inspector/"+file.Name, material[i], 0440, gid) != nil {
			return errPlacement
		}
	}
	if placePreparedFrontend(root, dirs, descriptor, frontend) != nil {
		return errPlacement
	}
	_, currentManifest, err := packageImages(root)
	if err != nil || !bytes.Equal(currentManifest, manifest) {
		return errPlacement
	}
	for _, name := range []string{"etc/aegvium/inspector", "etc/aegvium", "aegvium.install/roles", "var/db/aegvium", "etc", "usr/local/share/aegvium", "usr/local/share", "usr/local/libexec/aegvium", "usr/local/libexec", "usr/local", "usr", "var/db", "var", "aegvium.install"} {
		if dirs[name].Sync() != nil || dirs[name].Close() != nil {
			return errPlacement
		}
	}
	// Observed placement only. Not readiness, fresh custody, cleanup of the
	// command's own process/descendants, service enablement or serving authority.
	line := fmt.Sprintf("AGCOMMISSION1 %s %x %x\n", descriptor[8:40], sha256.Sum256(descriptor), sha256.Sum256(manifest))
	if n, err := io.WriteString(os.Stdout, line); err != nil || n != len(line) {
		return errPlacement
	}
	return nil
}
