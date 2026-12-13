//go:build openbsd && aegvium_native_pair_test && aegvium_frontend_source

// SPDX-License-Identifier: BSD-3-Clause
package frontendowner

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/gonz0w/aegvium/internal/localcontrol"
	"golang.org/x/sys/unix"
)

// Observe a private Unix listener from the foreground HAProxy process. The
// test has no IP listeners, upstream, configuration override or rc entry.
func TestPairFrontend(t *testing.T) {
	if os.Geteuid() != 604 {
		t.Fatal("unexpected frontend user")
	}
	control := os.NewFile(3, "pair-control")
	if control == nil {
		t.Fatal("missing control")
	}
	unix.CloseOnExec(3)
	q, err := unix.Kqueue()
	if err != nil {
		t.Fatal(err)
	}
	unix.CloseOnExec(q)
	queue := os.NewFile(uintptr(q), "pair-events")
	defer queue.Close()
	cmd := exec.Command("/usr/local/sbin/haproxy", "-db", "-f", "/usr/local/pair.cfg")
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	child := &originalChild{cmd: cmd, phase: childOriginal, queue: &heldFile{file: queue}}
	var ev unix.Kevent_t
	unix.SetKevent(&ev, cmd.Process.Pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ENABLE|unix.EV_ONESHOT)
	ev.Fflags = unix.NOTE_EXIT
	if _, err = unix.Kevent(q, []unix.Kevent_t{ev}, nil, nil); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(10 * time.Second)
	for {
		if seen, err := child.pollExit(); seen || err != nil || time.Now().After(until) {
			t.Fatal("frontend unavailable", err)
		}
		conn, err := net.DialTimeout("unix", "/tmp/pair126/front.sock", 100*time.Millisecond)
		if err == nil {
			// Completing a connect alone only proves a queued connection.
			// The no-backend listener must accept and close it itself.
			if err = conn.SetReadDeadline(until); err != nil {
				conn.Close()
				t.Fatal(err)
			}
			var b [1]byte
			n, readErr := conn.Read(b[:])
			if err = conn.Close(); err != nil || n != 0 || readErr != io.EOF {
				t.Fatal("frontend accept", readErr, err)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err = control.Write([]byte{'F'}); err != nil {
		t.Fatal(err)
	}
	var stamp [8]byte
	if _, err = io.ReadFull(control, stamp[:]); err != nil {
		t.Fatal(err)
	}
	sample := time.Now()
	now, err := localcontrol.KernelMillisSource()
	if err != nil {
		t.Fatal(err)
	}
	origin, err := localcontrol.ConservativeOrigin(sample, int64(binary.BigEndian.Uint64(stamp[:])), now)
	if err != nil {
		t.Fatal(err)
	}
	child.retirement.begin(origin)
	if err = child.retire(); err != nil || !child.finish || child.kill || child.late || child.uncertain ||
		child.phase != childConsumed || cmd.ProcessState == nil || !cmd.ProcessState.Success() {
		t.Fatalf("frontend retirement state=%v finish=%v kill=%v late=%v uncertain=%v phase=%v: %v", cmd.ProcessState, child.finish, child.kill, child.late, child.uncertain, child.phase, err)
	}
	if err = control.Close(); err != nil {
		t.Fatal(err)
	}
}
