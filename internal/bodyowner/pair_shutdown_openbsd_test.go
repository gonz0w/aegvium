//go:build openbsd && aegvium_native_pair_test && aegvium_transport_source && aegvium_engine_source && no_fs_access

// SPDX-License-Identifier: BSD-3-Clause
package bodyowner

import (
	"context"
	"os"
	"testing"
	"time"
)

// Only the diskless fixture supplies this private socket. No service entry,
// credentials, DATA listener or backend is involved.
func TestPairInspector(t *testing.T) {
	if os.Geteuid() != 65534 {
		t.Fatal("unexpected inspector user")
	}
	control := os.NewFile(3, "pair-control")
	if control == nil {
		t.Fatal("missing control")
	}
	engine, err := PrepareInspectorEngineSource("0123456789abcdef0123456789abcdef", policyPin())
	if err != nil {
		t.Fatal("engine construction", err)
	}
	if _, err = control.Write([]byte{'I'}); err != nil {
		t.Fatal(err)
	}
	if err = engine.RetireControlSource(control); err != nil {
		t.Fatal("stop", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	engine.StopSource()
	if err = engine.WaitDataSource(ctx); err != nil {
		t.Fatal("drain", err)
	}
	if control.Fd() != ^uintptr(0) {
		t.Fatal("control still open")
	}
}
