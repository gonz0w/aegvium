//go:build openbsd && amd64 && aegvium_offline33 && aegvium_smoke_test && aegvium_transport_source && aegvium_engine_source && no_fs_access

// SPDX-License-Identifier: BSD-3-Clause
package bodyowner

import (
	"context"
	"flag"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// A fresh process inherits the actual fd 2. No changes to the test runner's
// stderr, production descriptor selection, or supervisor log destination.
func TestOfflineDiagnosticFD(t *testing.T) {
	if flag.Arg(0) == "diagnostic-child" {
		mode := flag.Arg(1)
		if mode != "datagram" && mode != "blocking" && mode != "stream" {
			t.Fatal("unknown descriptor case")
		}
		var wantLost uint64
		if mode != "datagram" {
			wantLost = 1
		}
		s := InspectorEngineSource{owner: New(), diagnostics: acquireDiagnosticsSource()}
		if s.diagnostics.usable != (mode == "datagram") {
			t.Fatal("unexpected inherited descriptor classification")
		}
		s.owner.state.recordDataOutcome(Outcome{})
		s.drainDiagnosticsSource()
		s.drainDiagnosticsSource()
		if s.owner.state.audit.pending != 0 || s.owner.state.audit.lost != wantLost {
			t.Fatal("unexpected delivery accounting")
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		kind int
	}{
		{"datagram", syscall.SOCK_DGRAM | syscall.SOCK_NONBLOCK},
		{"blocking", syscall.SOCK_DGRAM},
		{"stream", syscall.SOCK_STREAM | syscall.SOCK_NONBLOCK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair, err := syscall.Socketpair(syscall.AF_UNIX, tc.kind|syscall.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer syscall.Close(pair[0])
			writer := os.NewFile(uintptr(pair[1]), "test-diagnostic")
			defer writer.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestOfflineDiagnosticFD$", "--", "diagnostic-child", tc.name)
			cmd.Stderr = writer
			if err := cmd.Run(); err != nil {
				t.Fatal(err)
			}
			var buf [65]byte
			receive := func() (int, error) {
				n, _, err := syscall.Recvfrom(pair[0], buf[:], syscall.MSG_DONTWAIT)
				return n, err
			}
			if tc.name == "datagram" {
				n, err := receive()
				var want [64]byte
				copy(want[:], "AGDIAG1\n")
				want[15], want[39] = 1, 1
				if err != nil || n != 64 || [64]byte(buf[:64]) != want {
					t.Fatal("missing or mismatched diagnostic")
				}
			}
			if _, err := receive(); err != syscall.EAGAIN {
				t.Fatal("unexpected additional delivery")
			}
		})
	}
}
