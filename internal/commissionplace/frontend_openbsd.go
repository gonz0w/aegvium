//go:build openbsd && aegvium_commission_source

// SPDX-License-Identifier: BSD-3-Clause
package commissionplace

import (
	"bytes"
	"crypto/sha256"
	"os"
	"syscall"

	"github.com/gonz0w/aegvium/internal/commission"
	"github.com/gonz0w/aegvium/internal/frontendconfig"
	"github.com/gonz0w/aegvium/internal/frontendowner"
	"github.com/gonz0w/aegvium/internal/offline33"
)

type frontendPlacement struct {
	mode, role, listen, image []byte
	candidate                 frontendconfig.Candidate
	plan                      []commission.RoleFile
	material                  map[string][]byte
	records                   [8192]byte
}

// Fixed protected placement only. The installed entry still refuses. This does
// not install HAProxy, create its account, parse private keys, start a process,
// enable a service, authenticate a peer or grant serving authority.
func placeFrontend(root *os.Root, dirs map[string]*os.File, descriptor []byte) error {
	mode, err := sourceBytes(root, "aegvium.install/frontend-mode", 9, 0400)
	if err != nil {
		return errPlacement
	}
	prepared, err := prepareFrontend(root, dirs, descriptor, mode, false)
	if err != nil {
		return err
	}
	return placePreparedFrontend(root, dirs, descriptor, prepared)
}

// Prepare from the same bounded bytes that placement will use. The private
// packaged path obtains its frontend executable from the installed package.
func prepareFrontend(root *os.Root, dirs map[string]*os.File, descriptor, mode []byte, packaged bool) (frontendPlacement, error) {
	var zero frontendPlacement
	switch string(mode) {
	case "external\n":
		if offline33.Enabled {
			return zero, errPlacement
		}
		// Explicitly selected external frontend; never ignore a requested bundle.
		if _, err := root.Lstat("aegvium.install/frontend"); !os.IsNotExist(err) {
			return zero, errPlacement
		}
		return frontendPlacement{mode: mode}, nil
	case "bundled\n":
	default:
		return zero, errPlacement
	}
	media, err := root.OpenFile("aegvium.install/frontend", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil || !directory(keep(media)) {
		return zero, errPlacement
	}
	dirs["aegvium.install/frontend"] = media
	role, err := sourceBytes(root, "aegvium.install/frontend/frontend-role", 253, 0400)
	if err != nil {
		return zero, errPlacement
	}
	listen, err := sourceBytes(root, "aegvium.install/frontend/frontend-listen", 21, 0400)
	if err != nil {
		return zero, errPlacement
	}
	candidate, plan, err := commission.FrontendFiles(descriptor, string(role), string(listen))
	if err != nil {
		return zero, errPlacement
	}
	extra := 3
	if packaged {
		extra = 2 // owner is already installed by the authenticated package.
	}
	entries, err := media.ReadDir(len(plan) + extra + 1)
	if err != nil || len(entries) != len(plan)+extra {
		return zero, errPlacement
	}
	allowed := map[string]bool{"frontend-role": true, "frontend-listen": true}
	if !packaged {
		allowed["frontend-owner"] = true
	}
	for _, file := range plan {
		allowed[file.Name] = true
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] || !entry.Type().IsRegular() {
			return zero, errPlacement
		}
	}
	material := make(map[string][]byte, len(plan))
	for _, file := range plan {
		raw, e := sourceBytes(root, "aegvium.install/frontend/"+file.Name, file.Limit, 0400)
		if e != nil {
			return zero, errPlacement
		}
		if file.Name == "server.der" || file.Name == "client.der" {
			if sha256.Sum256(raw) != file.Anchor {
				return zero, errPlacement
			}
		}
		material[file.Name] = raw
	}
	server, _ := candidate.Anchors()
	if !commission.MatchFrontendRoot(material["inspector-root.pem"], material["server.der"], server) {
		return zero, errPlacement
	}
	var image []byte
	if !packaged {
		image, err = sourceBytes(root, "aegvium.install/frontend/frontend-owner", commission.MaxImageBytes, 0400)
		if err != nil {
			return zero, errPlacement
		}
	}
	records, err := commission.FrontendInitialRecords(descriptor)
	if err != nil {
		return zero, errPlacement
	}
	return frontendPlacement{
		mode: mode, role: role, listen: listen, image: image,
		candidate: candidate, plan: plan, material: material, records: records,
	}, nil
}

func checkFrontendAccount(root *os.Root) error {
	master, group, err := accountFiles(root)
	if err != nil || !frontendAccountIdentity(master, group) {
		return errPlacement
	}
	return nil
}

func placePreparedFrontend(root *os.Root, dirs map[string]*os.File, descriptor []byte, input frontendPlacement) error {
	switch string(input.mode) {
	case "external\n":
		if offline33.Enabled {
			return errPlacement
		}
		if _, err := root.Lstat("aegvium.install/frontend"); !os.IsNotExist(err) {
			return errPlacement
		}
		return installBytes(root, dirs, "etc/aegvium/frontend-mode", input.mode, 0600, 0)
	case "bundled\n":
	default:
		return errPlacement
	}
	// The packaged principal is independently distinct from the inspector. No
	// account repair/creation or adoption of an existing destination is allowed.
	if checkFrontendAccount(root) != nil ||
		installBytes(root, dirs, "etc/aegvium/frontend-mode", input.mode, 0600, 0) != nil ||
		makeDirectory(root, dirs, "etc/aegvium/frontend", 0700) != nil {
		return errPlacement
	}
	for _, file := range input.plan {
		if installBytes(root, dirs, "etc/aegvium/frontend/"+file.Name, input.material[file.Name], 0600, 0) != nil {
			return errPlacement
		}
	}
	for _, file := range []struct {
		name string
		data []byte
	}{
		{"frontend-role", input.role}, {"frontend-listen", input.listen}, {"frontend.cfg", input.candidate.Bytes()},
	} {
		if installBytes(root, dirs, "etc/aegvium/frontend/"+file.name, file.data, 0600, 0) != nil {
			return errPlacement
		}
	}
	if input.image != nil && installBytes(root, dirs, "usr/local/libexec/aegvium/frontend-owner", input.image, 0555, 0) != nil {
		return errPlacement
	}
	if installBytes(root, dirs, "etc/aegvium/frontend/pair.agpair", descriptor, 0600, 0) != nil ||
		makeDirectory(root, dirs, "var/db/aegvium/frontend", 0700) != nil ||
		makeDirectory(root, dirs, "var/db/aegvium/frontend/consumed", 0700) != nil {
		return errPlacement
	}
	initial := frontendowner.InitialHistorySource()
	if installBytes(root, dirs, "var/db/aegvium/frontend/writer.lock", nil, 0600, 0) != nil ||
		installBytes(root, dirs, "var/db/aegvium/frontend/security.records", input.records[:], 0600, 0) != nil ||
		installBytes(root, dirs, "var/db/aegvium/frontend/launch.state", initial[:], 0600, 0) != nil {
		return errPlacement
	}
	for _, name := range []string{"var/db/aegvium/frontend/consumed", "var/db/aegvium/frontend"} {
		if dirs[name].Sync() != nil || dirs[name].Close() != nil {
			return errPlacement
		}
	}
	// Recompilation binds exact descriptor/role/listen input before final readback.
	again, _, err := commission.FrontendFiles(descriptor, string(input.role), string(input.listen))
	if err != nil || again.Digest() != input.candidate.Digest() || !bytes.Equal(again.Bytes(), input.candidate.Bytes()) {
		return errPlacement
	}
	for _, name := range []string{"etc/aegvium/frontend", "aegvium.install/frontend"} {
		if dirs[name].Sync() != nil || dirs[name].Close() != nil {
			return errPlacement
		}
	}
	return nil
}
