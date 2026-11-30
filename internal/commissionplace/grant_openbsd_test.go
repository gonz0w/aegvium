//go:build openbsd && aegvium_commission_source

// SPDX-License-Identifier: BSD-3-Clause
package commissionplace

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestInstallerReply(t *testing.T) {
	for _, tc := range []struct {
		name   string
		data   string
		rights int
		grant  bool
		ok     bool
	}{
		{"target", "T", 1, true, true},
		{"no target", "T", 0, true, false},
		{"two targets", "T", 2, true, false},
		{"wrong target reply", "C", 1, true, false},
		{"completion and hangup", "C", 0, false, true},
		{"wrong completion", "T", 0, false, false},
		{"extra data", "CC", 0, false, false},
		{"completion with rights", "C", 1, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(pair[0])
			var descriptors []int
			for range tc.rights {
				descriptors = append(descriptors, pair[0])
			}
			var control []byte
			if len(descriptors) > 0 {
				control = unix.UnixRights(descriptors...)
			}
			_, err = unix.SendmsgN(pair[1], []byte(tc.data), control, nil, 0)
			unix.Close(pair[1])
			if err != nil {
				t.Fatal(err)
			}
			want := byte('C')
			if tc.grant {
				want = 'T'
			}
			fd, err := receiveInstaller(pair[0], want, tc.grant)
			if fd >= 0 {
				defer unix.Close(fd)
			}
			if (err == nil) != tc.ok || (fd >= 0) != (tc.ok && tc.grant) {
				t.Fatalf("received fd %d, error %v", fd, err)
			}
			if fd >= 0 {
				flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
				if err != nil || flags&unix.FD_CLOEXEC == 0 {
					t.Fatal("missing close-on-exec")
				}
			}
		})
	}
}
