//go:build openbsd && aegvium_transport_source && aegvium_engine_source && no_fs_access

// SPDX-License-Identifier: BSD-3-Clause
// Package inspectorstartup composes one real inspector startup. This source
// entry composes policy, pairing, DATA and retirement ownership. The immutable
// false qualification gate refuses before any credential/engine/network effect.
package inspectorstartup

import (
	"context"
	"io"
	"sync/atomic"
	"time"

	"github.com/gonz0w/aegvium/internal/bodyowner"
	"github.com/gonz0w/aegvium/internal/requestctx"
)

var process struct {
	attempted atomic.Bool
	pair      *requestctx.InspectorSource
	engine    *bodyowner.InspectorEngineSource
	control   io.ReadWriteCloser
	network   *requestctx.SourceListeners
}

// RunSource has no material, descriptor, process or provider arguments. It is
// reachable only in the explicit source build, never an installed/default run.
func RunSource() (err error) {
	if !requestctx.SourceNetworkQualified() {
		return errStartup
	}
	if !process.attempted.CompareAndSwap(false, true) {
		return errStartup
	}
	defer func() {
		if recover() != nil {
			err = errStartup
		}
		if err != nil && process.engine != nil {
			process.engine.StopSource()
		}
	}()
	process.pair, err = requestctx.PrepareInspectorSource()
	if err != nil {
		return errStartup
	}
	process.engine, err = bodyowner.PrepareInspectorEngineSource(process.pair.Generation(), process.pair.PolicyPinSource())
	if err != nil {
		return errStartup
	}
	// The supervisor can start the frontend as soon as it observes AGSTART.
	// Bind both listeners before publishing that observation.
	process.network, err = process.pair.PrepareNetworkSource()
	// Keep the cleanup obligation across partial binds and failed confirmation.
	// Consume it before the first close attempt, including on error or panic.
	networkPending := process.network != nil
	defer func() {
		if networkPending {
			_ = process.network.StopSource()
			err = errStartup
		}
	}()
	if err != nil || process.network == nil {
		return errStartup
	}
	if process.pair.ConfirmPreparedSource() != nil {
		return errStartup
	}
	process.control, err = process.pair.ClaimControlSource()
	if err != nil {
		return errStartup
	}
	dataDone, controlDone, retireDone := make(chan error, 1), make(chan error, 1), make(chan error, 1)
	go func() { dataDone <- process.engine.ServeDataSource(process.network) }()
	go func() { controlDone <- process.network.ServeControlSource() }()
	go func() { retireDone <- process.engine.RetireControlSource(process.control) }()
	loops := loopResults{dataDone, controlDone, retireDone}
	err = loops.first()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	process.engine.StopSource()
	networkPending = false
	if process.network.StopSource() != nil {
		return errStartup
	}
	if loops.join(ctx) != nil || process.engine.WaitDataSource(ctx) != nil {
		return errStartup
	}
	return err
}
