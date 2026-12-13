// SPDX-License-Identifier: BSD-3-Clause
package inspectorstartup

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestShutdownOrdering(t *testing.T) {
	fault := errors.New("loop failed")
	for _, tc := range []struct {
		name               string
		first              string
		dataErr, retireErr error
		success            bool
	}{
		{"retirement first", "retire", nil, nil, true},
		{"data stopped before acknowledgement", "data", nil, nil, true},
		{"data stopped but acknowledgement failed", "data", nil, fault, false},
		{"early data failure", "data", fault, nil, false},
		{"early control exit", "control", nil, nil, false},
		{"retirement failed", "retire", nil, fault, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, control, retire := make(chan error, 1), make(chan error, 1), make(chan error, 1)
			loops := loopResults{data, control, retire}
			send := func(which string) {
				switch which {
				case "data":
					data <- tc.dataErr
				case "control":
					control <- nil
				case "retire":
					retire <- tc.retireErr
				}
			}
			send(tc.first)
			first := loops.first()
			for _, which := range []string{"data", "control", "retire"} {
				if which != tc.first {
					send(which)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			joined := loops.join(ctx)
			if (first == nil && joined == nil) != tc.success {
				t.Fatalf("first=%v join=%v", first, joined)
			}
			if tc.success && (len(data)+len(control)+len(retire) != 0) {
				t.Fatal("success without all three results")
			}
		})
	}
}

func TestDataStopNeedsRetirementResult(t *testing.T) {
	data := make(chan error, 1)
	data <- nil
	loops := loopResults{data, make(chan error), make(chan error)}
	if err := loops.first(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if loops.join(ctx) == nil {
		t.Fatal("accepted missing retirement result")
	}
}

func TestUnexpectedExitDoesNotWaitForUnrequestedStop(t *testing.T) {
	data, control := make(chan error, 1), make(chan error, 1)
	loops := loopResults{data, control, make(chan error)}
	control <- nil
	if loops.first() == nil {
		t.Fatal("unsolicited control exit accepted")
	}
	data <- nil
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := loops.join(ctx); err != nil {
		t.Fatal(err)
	}
}
