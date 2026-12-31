// SPDX-License-Identifier: BSD-3-Clause
package bodyowner

import (
	"github.com/corazawaf/coraza/v3/types"
	"testing"
)

func TestOfflineTrace(t *testing.T) {
	v := diagnosticBatch{n: 1, total: 1}
	event := auditEvent{5, 7}
	encode := func(trace offlineTrace, b diagnosticBatch, seq diagnosticSequence, e auditEvent) bool {
		var counter diagnosticSequence
		p, _ := counter.frame(b, e)
		before := p
		trace.encode(&p, b, seq)
		if p == before {
			return false
		}
		copy(before[:8], "AGOBS1\n\n")
		before[43], before[44], before[45] = 1, 2, 9
		if p != before {
			t.Fatal("unexpected envelope")
		}
		return true
	}
	var good offlineTrace
	good.phase(types.PhaseRequestHeaders)
	good.phase(types.PhaseRequestBody)
	good.dispatch()
	if !encode(good, v, 1, event) {
		t.Fatal("missing observation")
	}
	for _, steps := range [][]int{{}, {1, 2}, {2, 1, 0}, {1, 1, 2, 0}, {1, 2, 0, 0}, {1, 2, 9}, {257, 2, 0}, {1, 258, 0}, {1, 2, 0, 1}, {0, 1, 2, 0}} {
		var trace offlineTrace
		for _, step := range steps {
			if step == 0 {
				trace.dispatch()
			} else {
				trace.phase(types.RulePhase(step))
			}
		}
		if encode(trace, v, 1, event) {
			t.Fatal("invalid observation accepted")
		}
	}
	for _, b := range []diagnosticBatch{{n: 2, total: 1}, {n: 1, total: 2}, {n: 1, total: 1, lost: 1}, {n: 1, total: 1, overwritten: 1}, {n: 1, total: 1, prejob: true}} {
		if encode(good, b, 1, event) {
			t.Fatal("invalid batch accepted")
		}
	}
	if encode(good, v, 2, event) || encode(good, v, 1, auditEvent{4, 7}) || encode(good, v, 1, auditEvent{5, 3}) {
		t.Fatal("wrong terminal classification")
	}
}
