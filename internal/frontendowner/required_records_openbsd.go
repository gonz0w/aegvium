//go:build openbsd && aegvium_frontend_source

// SPDX-License-Identifier: BSD-3-Clause
package frontendowner

import (
	"bytes"
	"crypto/sha256"

	"github.com/gonz0w/aegvium/internal/commission"
)

const requiredRecordBytes = 8192
const requiredSegmentBytes = 4096

// Fixed frontend record DATA only. This deliberately differs from inspector
// AEGREQ1's executable-pin record: the payload is the owner's exact G/D/profile
// tuple. No parsed record, checksum or returned plan proves physical cleanup.
type frontendRequiredRecords struct {
	raw    [requiredRecordBytes]byte
	active int
	tuple  [104]byte
	intent bool
}

func requiredZero(raw []byte) bool {
	for _, c := range raw {
		if c != 0 {
			return false
		}
	}
	return true
}
func requiredNext(g string) (string, bool) {
	if g == "00000000000000000000000000000000" {
		return "00000000000000000000000000000001", true
	}
	return nextGeneration(g)
}
func requiredTuple(raw []byte) bool {
	return lifetimeDataRecord(raw) && string(raw[8:40]) != "00000000000000000000000000000000"
}
func requiredEvent(phase byte, tuple [104]byte) (raw [128]byte, ok bool) {
	if phase != 'U' && phase != 'C' || !requiredTuple(tuple[:]) {
		return raw, false
	}
	copy(raw[:8], "AEGFRQ1\n")
	raw[8] = phase
	copy(raw[16:120], tuple[:])
	return raw, true
}
func requiredSegmentHash(raw []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(raw[:48])
	_, _ = h.Write(raw[80:requiredSegmentBytes])
	var result [32]byte
	copy(result[:], h.Sum(nil))
	return result
}
func requiredSeal(raw []byte) {
	sum := requiredSegmentHash(raw)
	copy(raw[48:80], sum[:])
}
func requiredSegment(raw []byte) (last [104]byte, ok bool) {
	if len(raw) != requiredSegmentBytes || string(raw[:8]) != "AEGSEC1\n" || raw[8] != 'A' && raw[8] != 'S' || raw[9] > 30 || raw[9]%2 != 0 || raw[8] == 'S' && raw[9] != 30 || !requiredZero(raw[10:16]) || !requiredZero(raw[112:128]) || !generation(string(raw[16:48])) || string(raw[16:48]) == "00000000000000000000000000000000" || !generation(string(raw[80:112])) {
		return last, false
	}
	sum := requiredSegmentHash(raw)
	if !bytes.Equal(raw[48:80], sum[:]) || !requiredZero(raw[128+int(raw[9])*128:]) {
		return last, false
	}
	prior := string(raw[80:112])
	for i := 0; i < int(raw[9]); i++ {
		r := raw[128+i*128 : 128+(i+1)*128]
		phase := byte('U')
		if i%2 != 0 {
			phase = 'C'
		}
		if string(r[:8]) != "AEGFRQ1\n" || r[8] != phase || !requiredZero(r[9:16]) || !requiredZero(r[120:]) || !requiredTuple(r[16:120]) {
			return last, false
		}
		if i%2 == 0 {
			want, valid := requiredNext(prior)
			if !valid || string(r[24:56]) != want {
				return last, false
			}
			copy(last[:], r[16:120])
		} else {
			if !bytes.Equal(r[16:120], last[:]) {
				return last, false
			}
			prior = string(last[8:40])
		}
	}
	return last, true
}

// Validate only a clean history under the caller's existing actual writer and
// continuous namespace provenance. Odd/unpaired intent is never repaired.
func requiredCleanData(raw *[requiredRecordBytes]byte, current [104]byte) (active int, ok bool) {
	if raw == nil {
		return 0, false
	}
	active = 0
	if raw[8] != 'A' {
		active = 1
	}
	a := raw[active*requiredSegmentBytes : (active+1)*requiredSegmentBytes]
	b := raw[(1-active)*requiredSegmentBytes : (2-active)*requiredSegmentBytes]
	last, valid := requiredSegment(a)
	if !valid || a[8] != 'A' || a[9] > 28 {
		return 0, false
	}
	if !requiredZero(b) {
		old, valid := requiredSegment(b)
		next, seq := nextGeneration(string(b[16:48]))
		if !valid || b[8] != 'S' || !seq || next != string(a[16:48]) || !bytes.Equal(old[8:40], a[80:112]) {
			return 0, false
		}
		if a[9] == 0 {
			last = old
		}
	} else if string(a[16:48]) != "00000000000000000000000000000001" {
		return 0, false
	}
	if current == [104]byte{} {
		// Initial anchor is checked against the actual desired first tuple by
		// requiredAdmissionData; blank current bytes grant no generation.
		return active, last == [104]byte{} && active == 0 && requiredZero(b)
	}
	return active, requiredTuple(current[:]) && last == current
}
func requiredAdmissionData(raw *[requiredRecordBytes]byte, current, next [104]byte) (*frontendRequiredRecords, bool) {
	active, ok := requiredCleanData(raw, current)
	if !ok || !requiredTuple(next[:]) {
		return nil, false
	}
	if current == [104]byte{} {
		if !commission.InitialRecordsMatch(next[8:40], raw[:]) {
			return nil, false
		}
	} else {
		g, valid := nextGeneration(string(current[8:40]))
		if !valid || g != string(next[8:40]) {
			return nil, false
		}
	}
	return &frontendRequiredRecords{raw: *raw, active: active, tuple: next}, true
}
func (r *frontendRequiredRecords) appendIntentData() bool {
	if r == nil || r.intent {
		return false
	}
	p := r.raw[r.active*requiredSegmentBytes : (r.active+1)*requiredSegmentBytes]
	if p[8] != 'A' || p[9] > 28 || p[9]%2 != 0 {
		return false
	}
	event, ok := requiredEvent('U', r.tuple)
	if !ok {
		return false
	}
	copy(p[128+int(p[9])*128:], event[:])
	p[9]++
	requiredSeal(p)
	r.intent = true
	return true
}
func (r *frontendRequiredRecords) appendCleanData() bool {
	if r == nil || !r.intent {
		return false
	}
	p := r.raw[r.active*requiredSegmentBytes : (r.active+1)*requiredSegmentBytes]
	if p[8] != 'A' || p[9] < 1 || p[9] > 29 || p[9]%2 != 1 {
		return false
	}
	prior, ok := requiredEvent('U', r.tuple)
	if !ok || !bytes.Equal(p[128+(int(p[9])-1)*128:128+int(p[9])*128], prior[:]) {
		return false
	}
	event, ok := requiredEvent('C', r.tuple)
	if !ok {
		return false
	}
	copy(p[128+int(p[9])*128:], event[:])
	p[9]++
	if p[9] == 30 {
		p[8] = 'S'
	}
	requiredSeal(p)
	r.intent = false
	return true
}

// Called only after the actual clean segment commit, never on U admission or
// active stop/wait. This yields data for one other-segment commit, not disposal
// or cleanup authority. Native partial-write/crash behavior remains unqualified.
func (r *frontendRequiredRecords) rotateCleanData() (rotate bool, ok bool) {
	if r == nil || r.intent {
		return false, false
	}
	a := r.raw[r.active*requiredSegmentBytes : (r.active+1)*requiredSegmentBytes]
	if a[9] != 30 {
		return false, a[8] == 'A'
	}
	if a[8] != 'S' {
		return false, false
	}
	seq, valid := nextGeneration(string(a[16:48]))
	if !valid {
		return false, false
	}
	other := 1 - r.active
	b := r.raw[other*requiredSegmentBytes : (other+1)*requiredSegmentBytes]
	if !requiredZero(b) {
		_, valid := requiredSegment(b)
		if !valid || b[8] != 'S' || bytes.Compare(b[16:48], a[16:48]) >= 0 {
			return false, false
		}
	}
	clear(b)
	copy(b[:8], "AEGSEC1\n")
	b[8] = 'A'
	copy(b[16:48], seq)
	copy(b[80:112], r.tuple[8:40])
	requiredSeal(b)
	r.active = other
	return true, true
}
