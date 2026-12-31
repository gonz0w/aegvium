//go:build openbsd && amd64 && aegvium_offline33 && aegvium_smoke_test && aegvium_transport_source && aegvium_engine_source && no_fs_access

// SPDX-License-Identifier: BSD-3-Clause
package bodyowner

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/gonz0w/aegvium/internal/requestctx"
	smoke "github.com/gonz0w/aegvium/tools/offline33smoke"
)

// Record what the pinned engine returns to the real coordinator. Forward
// the original values unchanged. Only the transport is an in-memory fixture.
type phaseObserver struct {
	transactionFactory
	phases []types.RulePhase
}

type observedTransaction struct {
	types.Transaction
	transactionState
	observer *phaseObserver
}

func (o *phaseObserver) NewTransactionWithID(id string) types.Transaction {
	tx := o.transactionFactory.NewTransactionWithID(id)
	return &observedTransaction{tx, tx.(transactionState), o}
}

func (tx *observedTransaction) LastPhase() types.RulePhase {
	phase := tx.transactionState.LastPhase()
	tx.observer.phases = append(tx.observer.phases, phase)
	return phase
}

// Run once in a fresh offline test process. No listener, credentials,
// installed service, exported phase field or change to the policy.
func TestOfflineInspectionPhases(t *testing.T) {
	o, err := newPinnedEngineOwner()
	if err != nil {
		t.Fatal("pinned engine preparation failed")
	}
	observer := &phaseObserver{transactionFactory: o.state.engine.factory}
	o.state.engine.factory = observer
	g, err := o.NewGeneration(engineTestGeneration)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		g.Retire()
		engineReached(t, o.state.engine.cacheDone)
	}()
	s := newOwnedData(t)
	s.row.PolicyPin = policyPin()
	s.row.Method, s.row.Target, s.row.Body = "GET", "/", nil
	s.row.SNI, s.row.PublicPort = smoke.PublicName, 18443
	s.row.Fields = []requestctx.Field{{Name: "Host", Value: smoke.Authority}, {Name: "Connection", Value: "close"}}
	var beforeExchange []types.RulePhase
	s.onCall = func(call string) {
		if call == "exchange" {
			beforeExchange = slices.Clone(observer.phases)
		}
	}
	in, err := o.ReserveInbound()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	j, err := g.beginOwned(ctx, in, nil, 0, nil, s, false)
	if err != nil {
		_ = in.Close()
		t.Fatal(err)
	}
	out, err := j.Wait(ctx)
	if err != nil || !out.Joined || out.Engine.Fault != EngineNone || !out.Engine.Released || !out.Engine.CleanupCertain || out.Engine.InspectionComplete {
		t.Fatal("incomplete or unexpected transaction outcome")
	}
	want := []types.RulePhase{types.PhaseRequestHeaders, types.PhaseRequestBody}
	if !slices.Equal(beforeExchange, want) || !slices.Equal(observer.phases, want) || s.attempts.Load() != 1 || s.rejects.Load() != 0 {
		t.Fatal("expected both pinned engine phases before the sole exchange")
	}
	v := o.takeDiagnostics()
	if v.n != 1 || v.events[0] != (auditEvent{5, 7}) || v.lost != 0 || v.overwritten != 0 {
		t.Fatal("missing clean terminal event")
	}
	var seq diagnosticSequence
	frame, ok := seq.frame(v, v.events[0])
	if !ok || string(frame[:8]) != "AGOBS1\n\n" || [3]byte(frame[43:46]) != [3]byte{1, 2, 9} {
		t.Fatal("missing same-job installed format observations")
	}
}
