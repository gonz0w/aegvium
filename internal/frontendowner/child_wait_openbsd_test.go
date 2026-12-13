//go:build openbsd && aegvium_frontend_source && aegvium_native_child_test

// SPDX-License-Identifier: BSD-3-Clause
package frontendowner

import (
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Only the original-child wait and retirement paths run. The child reports
// when its USR1 handler is ready, then blocks on its private input pipe.
func TestNativeChildShutdownOutcome(t *testing.T) {
	for _, tc := range []struct {
		name        string
		requestStop bool
		exitCode    string
	}{
		{"requested", true, "0"},
		{"requested-failure", true, "2"},
		{"unsolicited-zero", false, "0"},
		{"unsolicited-nonzero", false, "2"},
		{"stop-after-queued-exit", false, "0"},
		{"stop-after-observed-exit", false, "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, err := unix.Kqueue()
			if err != nil {
				t.Fatal(err)
			}
			unix.CloseOnExec(q)
			queue := os.NewFile(uintptr(q), "child-events")
			defer queue.Close()
			cmd := exec.Command("/bin/ksh", "-c", "trap 'exit "+tc.exitCode+"' USR1; printf R; read -r line; exit "+tc.exitCode)
			input, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			ready, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			c := &originalChild{cmd: cmd, phase: childOriginal, queue: &heldFile{file: queue}}
			var event unix.Kevent_t
			unix.SetKevent(&event, cmd.Process.Pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ENABLE|unix.EV_ONESHOT)
			event.Fflags = unix.NOTE_EXIT
			if _, err := unix.Kevent(q, []unix.Kevent_t{event}, nil, nil); err != nil {
				t.Fatal(err)
			}
			var b [1]byte
			if _, err := io.ReadFull(ready, b[:]); err != nil || b[0] != 'R' {
				t.Fatal("child did not become ready", err)
			}
			if tc.requestStop {
				err := c.retire()
				if !c.finish || c.kill || c.retirement.origin.IsZero() ||
					(tc.exitCode == "0" && err != nil) ||
					(tc.exitCode != "0" && (err != ErrUnavailable || c.waitErr == nil)) {
					t.Fatalf("requested shutdown: wait=%v retirement=%v", c.waitErr, err)
				}
			} else {
				if err := input.Close(); err != nil {
					t.Fatal(err)
				}
				poll := []unix.PollFd{{Fd: int32(q), Events: unix.POLLIN}}
				n, err := unix.Poll(poll, 3000)
				if err != nil || n != 1 || poll[0].Revents&unix.POLLIN == 0 {
					t.Fatalf("child did not queue an exit: %d, %v", n, err)
				}
				if tc.name != "stop-after-queued-exit" {
					if seen, err := c.pollExit(); err != nil || !seen {
						t.Fatalf("missing exit event: %v", err)
					}
				}
				if strings.HasPrefix(tc.name, "stop-after-") {
					err = c.retire()
				} else {
					err = c.waitOnce()
				}
				if err != ErrUnavailable || c.finish || c.kill || !c.retirement.origin.IsZero() {
					t.Fatalf("unsolicited exit reported as requested: %v", err)
				}
			}
			if c.phase != childConsumed || c.uncertain || c.late || cmd.ProcessState == nil ||
				c.waitOnce() != ErrUnavailable || c.stop(true) != ErrUnavailable {
				t.Fatal("original child retirement was not final")
			}
		})
	}
}
