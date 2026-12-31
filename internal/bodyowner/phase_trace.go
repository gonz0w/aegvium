// SPDX-License-Identifier: BSD-3-Clause
package bodyowner

import "github.com/corazawaf/coraza/v3/types"

// Only the offline build and portable tests instantiate offlineTrace.
// The zero value belongs to a fresh job. Invalid observations are sticky.
type offlineTrace [3]byte

func (t *offlineTrace) phase(p types.RulePhase) {
	switch {
	case p == types.PhaseRequestHeaders && *t == (offlineTrace{}):
		t[0] = byte(p)
	case p == types.PhaseRequestBody && *t == (offlineTrace{1}):
		t[1] = byte(p)
	default:
		*t = offlineTrace{255}
	}
}

func (t *offlineTrace) dispatch() {
	if *t == (offlineTrace{1, 2}) {
		t[2] = 9
	} else {
		*t = offlineTrace{255}
	}
}

func (t offlineTrace) encode(p *[diagnosticFrameSize]byte, v diagnosticBatch, seq diagnosticSequence) {
	if t != (offlineTrace{1, 2, 9}) || seq != 1 || v.n != 1 || v.total != 1 ||
		v.lost != 0 || v.overwritten != 0 || v.prejob || p[40] != auditResponseWritten ||
		p[41] != auditPossible|auditWritten|auditCertain {
		return
	}
	copy(p[:8], "AGOBS1\n\n")
	copy(p[43:46], t[:])
}
