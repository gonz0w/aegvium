//go:build !openbsd || !amd64 || !aegvium_offline33

// SPDX-License-Identifier: BSD-3-Clause
package bodyowner

import "github.com/corazawaf/coraza/v3/types"

type phaseTrace struct{}

func (*phaseTrace) phase(types.RulePhase)                                                 {}
func (*phaseTrace) dispatch()                                                             {}
func (phaseTrace) encode(*[diagnosticFrameSize]byte, diagnosticBatch, diagnosticSequence) {}
