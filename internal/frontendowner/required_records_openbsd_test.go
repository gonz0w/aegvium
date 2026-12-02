//go:build openbsd && aegvium_frontend_source

// SPDX-License-Identifier: BSD-3-Clause
package frontendowner

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gonz0w/aegvium/internal/commission"
)

// Authored OpenBSD-only source cases. NONE has run on the development host.
func requiredLiterals(t *testing.T) (tuple [104]byte, intent, clean [128]byte) {
	t.Helper()
	raw, e := os.ReadFile("testdata/required-records.json")
	var f struct {
		Tuple  string `json:"tuple_hex"`
		Intent string `json:"intent_record_hex"`
		Clean  string `json:"clean_record_hex"`
	}
	if e != nil || json.Unmarshal(raw, &f) != nil {
		t.Fatal("independent frontend record fixture")
	}
	for i, text := range []string{f.Tuple, f.Intent, f.Clean} {
		b, e := hex.DecodeString(text)
		if e != nil || i == 0 && len(b) != 104 || i != 0 && len(b) != 128 {
			t.Fatal("literal size")
		}
		switch i {
		case 0:
			copy(tuple[:], b)
		case 1:
			copy(intent[:], b)
		case 2:
			copy(clean[:], b)
		}
	}
	return
}
func initialRequired(t *testing.T, g string) [8192]byte {
	t.Helper()
	raw, e := os.ReadFile("../requestctx/testdata/pair2_joint.json")
	var f struct {
		Descriptor string `json:"descriptor_hex"`
	}
	if e != nil || json.Unmarshal(raw, &f) != nil {
		t.Fatal("descriptor fixture")
	}
	d, e := hex.DecodeString(f.Descriptor)
	if e != nil || len(d) < 40 {
		t.Fatal("descriptor bytes")
	}
	copy(d[8:40], g)
	out, e := commission.FrontendInitialRecords(d)
	if e != nil {
		t.Fatal("fixed fresh frontend staging")
	}
	return out
}
func TestFrontendRequiredEventMatchesIndependentLiteral(t *testing.T) {
	tuple, wantU, wantC := requiredLiterals(t)
	for _, tc := range []struct {
		phase byte
		want  [128]byte
	}{{'U', wantU}, {'C', wantC}} {
		got, ok := requiredEvent(tc.phase, tuple)
		if !ok || got != tc.want {
			t.Fatal("frontend event changed frozen data layout")
		}
	}
	if _, ok := requiredEvent('X', tuple); ok {
		t.Fatal("unknown event")
	}
	for _, at := range []int{0, 8, 40, 72} {
		bad := tuple
		bad[at] = 0
		if at == 40 {
			clear(bad[40:72])
		}
		if _, ok := requiredEvent('U', bad); ok {
			t.Fatal("invalid tuple event")
		}
	}
	zeroG := tuple
	copy(zeroG[8:40], strings.Repeat("0", 32))
	if _, ok := requiredEvent('U', zeroG); ok {
		t.Fatal("zero generation")
	}
}
func TestFrontendRequiredIntentAndCleanDataAreNotAuthority(t *testing.T) {
	tuple, wantU, wantC := requiredLiterals(t)
	raw := initialRequired(t, string(tuple[8:40]))
	// Same existing independent AEGSEC1 initial header, not producer output.
	header, e := hex.DecodeString("414547534543310a410000000000000030303030303030303030303030303030303030303030303030303030303030316c62877b8a130254571b00c12c186b5a8dafe211b260f9250640bb2095eb4c8d303030303030303030303030303030303030303030303030303030303030303000000000000000000000000000000000")
	if e != nil || !bytes.Equal(raw[:128], header) || !requiredZero(raw[128:]) {
		t.Fatal("fresh initializer drift")
	}
	data, ok := requiredAdmissionData(&raw, [104]byte{}, tuple)
	if !ok || !data.appendIntentData() || data.raw[9] != 1 || !bytes.Equal(data.raw[128:256], wantU[:]) {
		t.Fatal("intent data append")
	}
	if _, ok := requiredAdmissionData(&data.raw, [104]byte{}, tuple); ok {
		t.Fatal("unpaired intent supplies new admission")
	}
	if data.appendIntentData() {
		t.Fatal("intent repeated")
	}
	if !data.appendCleanData() || data.raw[9] != 2 || !bytes.Equal(data.raw[256:384], wantC[:]) {
		t.Fatal("clean data append")
	}
	if data.appendCleanData() {
		t.Fatal("clean repeated")
	}
	if rotate, ok := data.rotateCleanData(); !ok || rotate {
		t.Fatal("early rotation")
	}
	if _, ok := requiredCleanData(&data.raw, tuple); !ok {
		t.Fatal("clean tuple binding")
	}
	next := tuple
	copy(next[8:40], "00000000000000000000000000000002")
	if _, ok := requiredAdmissionData(&data.raw, tuple, next); !ok {
		t.Fatal("normal next generation")
	}
	if _, ok := requiredAdmissionData(&data.raw, tuple, tuple); ok {
		t.Fatal("same generation replay")
	}
	wrong := tuple
	wrong[40] ^= 1
	if _, ok := requiredAdmissionData(&data.raw, wrong, next); ok {
		t.Fatal("prior full tuple mismatch")
	}
	copy(next[8:40], "00000000000000000000000000000003")
	if _, ok := requiredAdmissionData(&data.raw, tuple, next); ok {
		t.Fatal("generation gap")
	}
	for _, at := range []int{0, 8, 9, 10, 16, 48, 80, 112, 128, 136, 144, 152, 184, 248, 4096, 8191} {
		bad := data.raw
		bad[at] ^= 1
		if _, ok := requiredCleanData(&bad, tuple); ok {
			t.Fatal("changed/truncated/foreign data")
		}
	}
	foreign := data.raw
	copy(foreign[128:136], "AEGREQ1\n")
	requiredSeal(foreign[:4096])
	if _, ok := requiredCleanData(&foreign, tuple); ok {
		t.Fatal("inspector event reinterpreted")
	}
}
func TestFrontendRequiredCleanBoundaryRotationAndExhaustion(t *testing.T) {
	tuple, _, _ := requiredLiterals(t)
	raw := initialRequired(t, "00000000000000000000000000000001")
	var current [104]byte
	for n := 1; n <= 45; n++ {
		next := tuple
		copy(next[8:40], fmt.Sprintf("%032x", n))
		data, ok := requiredAdmissionData(&raw, current, next)
		if !ok || !data.appendIntentData() {
			t.Fatal("bounded admission")
		}
		if rotate, ok := data.rotateCleanData(); ok || rotate {
			t.Fatal("rotation during pending intent")
		}
		if !data.appendCleanData() {
			t.Fatal("clean pair")
		}
		before := data.raw
		active := data.active
		rotate, ok := data.rotateCleanData()
		if !ok || rotate != (n%15 == 0) {
			t.Fatal("wrong clean rotation boundary")
		}
		if rotate && !bytes.Equal(before[active*4096:(active+1)*4096], data.raw[active*4096:(active+1)*4096]) {
			t.Fatal("newest sealed segment lost")
		}
		if _, ok := requiredCleanData(&data.raw, next); !ok {
			t.Fatal("rotated current binding")
		}
		raw, current = data.raw, next
	}
	// Force only the fixed segment-sequence exhaustion data boundary. Native
	// commit ordering, locks, fsync and failure effects are separate UNRUN gates.
	r := &frontendRequiredRecords{tuple: current, active: 0}
	copy(r.raw[:8], "AEGSEC1\n")
	r.raw[8], r.raw[9] = 'S', 30
	copy(r.raw[16:48], strings.Repeat("f", 32))
	if rotate, ok := r.rotateCleanData(); ok || rotate {
		t.Fatal("segment sequence wrapped")
	}
}
func TestFrontendRequiredArbitraryFirstGenerationAndMissingHistory(t *testing.T) {
	tuple, _, _ := requiredLiterals(t)
	for _, g := range []string{"0123456789abcdef0123456789abcdef", "ffffffffffffffffffffffffffffffff"} {
		raw := initialRequired(t, g)
		next := tuple
		copy(next[8:40], g)
		if _, ok := requiredAdmissionData(&raw, [104]byte{}, next); !ok {
			t.Fatal("arbitrary admitted first generation")
		}
		if _, ok := requiredAdmissionData(&raw, next, next); ok {
			t.Fatal("initial bytes impersonated completed prior event")
		}
	}
	if _, ok := requiredAdmissionData(&[8192]byte{}, [104]byte{}, tuple); ok {
		t.Fatal("missing file content adopted")
	}
}
