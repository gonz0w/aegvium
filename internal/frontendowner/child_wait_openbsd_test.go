//go:build openbsd && aegvium_frontend_source && aegvium_native_child_test

// SPDX-License-Identifier: BSD-3-Clause
package frontendowner

import (
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Run in a fresh process. A shell trap can stay deferred during a blocking
// read, which would measure shell behavior instead of the owner's signal.
func TestNativeExitHelper(t *testing.T) {
	code := os.Getenv("AEGVIUM_TEST_EXIT")
	if code != "0" && code != "2" {
		t.Skip("subprocess only")
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGUSR1)
	eof := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := os.Stdin.Read(b[:])
		eof <- err
	}()
	if _, err := os.Stdout.Write([]byte{'R'}); err != nil {
		os.Exit(3)
	}
	select {
	case <-sig:
	case err := <-eof:
		if err != io.EOF {
			os.Exit(3)
		}
	}
	if code == "2" {
		os.Exit(2)
	}
	os.Exit(0)
}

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
			cmd := exec.Command(os.Args[0], "-test.run=^TestNativeExitHelper$")
			cmd.Env = []string{"AEGVIUM_TEST_EXIT=" + tc.exitCode, "GOMAXPROCS=1"}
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
					(tc.exitCode != "0" && (err != ErrUnavailable || c.waitErr == nil || c.state == nil || c.state.ExitCode() != 2)) {
					t.Fatalf("requested shutdown: wait=%v retirement=%v", c.waitErr, err)
				}
			} else {
				if err := input.Close(); err != nil {
					t.Fatal(err)
				}
				poll := []unix.PollFd{{Fd: int32(q), Events: unix.POLLIN}}
				// An interrupted poll spends the same budget. Never restart
				// the timeout or perform a consuming wait to observe readiness.
				until := time.Now().Add(3 * time.Second)
				var n int
				for {
					left := time.Until(until)
					if left <= 0 {
						t.Fatal("child exit timeout")
					}
					n, err = unix.Poll(poll, int((left+time.Millisecond-1)/time.Millisecond))
					if err != unix.EINTR {
						break
					}
				}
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
