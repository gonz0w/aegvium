// SPDX-License-Identifier: BSD-3-Clause
package bodyowner

import (
	"encoding/hex"
	"math"
	"strings"
	"testing"
	"unsafe"
)

// The descriptor test expects a not-forwarded event. The zero value of
// ReadFailure is distinct from None and would encode an input rejection.
func recordDiagnosticFixture(o *Owner) {
	o.state.recordDataOutcome(Outcome{ReadFailure: None})
}

func diagnosticFixtureFrame() [64]byte {
	var want [64]byte
	copy(want[:], "AGDIAG1\n")
	want[15], want[39] = 1, 1
	return want
}

func TestDiagnosticDescriptorFixture(t *testing.T) {
	o := New()
	recordDiagnosticFixture(o)
	v := o.takeDiagnostics()
	var seq diagnosticSequence
	if got, ok := seq.frame(v, v.events[0]); v.n != 1 || !ok || got != diagnosticFixtureFrame() {
		t.Fatal("descriptor fixture does not produce the expected frame")
	}
}

func TestDiagnosticFrameIndependentLiteral(t *testing.T) {
	// Frozen before production edits in aegvium-diagnostics-freeze-20261023.json.
	want := "414744494147310a0000000000000001000000000000000200000000000000030000000000000004050701000000000000000000000000000000000000000000"
	var s diagnosticSequence
	p, ok := s.frame(diagnosticBatch{lost: 2, overwritten: 3, total: 4, prejob: true}, auditEvent{5, 7})
	if !ok || len(p) != 64 || hex.EncodeToString(p[:]) != want {
		t.Fatal("independent diagnostic frame mismatch")
	}
	s = diagnosticSequence(math.MaxUint64)
	if _, ok = s.frame(diagnosticBatch{}, auditEvent{}); ok {
		t.Fatal("sequence exhausted but wrapped")
	}
}

func TestDiagnosticPendingCursorSurvivesSaturation(t *testing.T) {
	o := New()
	s := o.state
	if unsafe.Sizeof(s.audit) > 64 {
		t.Fatal("producer logical budget exceeded")
	}
	// Unique fixed flags make independent FIFO assertions even for equal classes.
	for i := 0; i < 18; i++ {
		s.recordDataOutcome(Outcome{})
		s.audit.events[(s.audit.next+15)%16].flags = uint8(i)
	}
	if s.audit.lost != 2 || s.audit.overwritten != 2 {
		t.Fatal("pending overwrite loss missing")
	}
	s.audit.total = math.MaxUint64
	s.audit.overwritten = math.MaxUint64
	for group := 0; group < 4; group++ {
		v := o.takeDiagnostics()
		if v.n != 4 || v.total != math.MaxUint64 {
			t.Fatal("bounded independent cursor")
		}
		for i := 0; i < 4; i++ {
			if v.events[i].flags != uint8(2+group*4+i) {
				t.Fatal("lost order or duplicate")
			}
		}
	}
	if o.takeDiagnostics().n != 0 {
		t.Fatal("duplicate delivery after drain")
	}
	s.recordDataOutcome(Outcome{})
	if o.takeDiagnostics().n != 1 || o.takeDiagnostics().n != 0 {
		t.Fatal("new event lost after total saturation")
	}
	s.audit.lost = math.MaxUint64
	o.loseDiagnostics(4)
	if s.audit.lost != math.MaxUint64 {
		t.Fatal("loss counter wrapped")
	}
	s.recordDataOutcome(Outcome{})
	o.Stop()
	if o.takeDiagnostics().n != 0 || s.audit.pending == 0 {
		t.Fatal("stop drained or erased pending diagnostic")
	}
}

// The phase methods can return nil even if the engine never reached the
// expected phase. Observe both LastPhase checks before the exchange, and
// independently verify the single terminal event produced after cleanup.
func TestDiagnosticPhaseOrder(t *testing.T) {
	for _, tc := range []struct {
		name          string
		staleAt       int
		order         string
		result, flags uint8
	}{
		{"complete", 0, "headers last body last exchange", 5, 7},
		{"stale headers", 1, "headers last", 3, 4},
		{"stale body", 2, "headers last body last", 3, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := newEngineTx(t, false, false)
			o, g, ctx, _ := engineFixture(t, newEngineFactory(t, tx))
			s := newOwnedData(t)
			var order []string
			var checks int
			tx.hook = func(call string) {
				switch call {
				case "headers", "body", "last":
					order = append(order, call)
				}
				if call == "last" {
					checks++
					if checks == tc.staleAt {
						tx.last = 0
					}
				}
			}
			s.onCall = func(call string) {
				if call == "exchange" {
					order = append(order, call)
				}
			}
			out := engineJoin(t, beginOwnedData(t, o, g, ctx, tx, s))
			if strings.Join(order, " ") != tc.order || !out.Engine.CleanupCertain || !out.Engine.Released || tx.closeCalls.Load() != 1 {
				t.Fatal("unexpected phase, exchange or cleanup order")
			}
			v := o.takeDiagnostics()
			if v.n != 1 || v.total != 1 || v.lost != 0 || v.events[0] != (auditEvent{tc.result, tc.flags}) || o.takeDiagnostics().n != 0 {
				t.Fatal("unexpected terminal diagnostic")
			}
		})
	}
}
