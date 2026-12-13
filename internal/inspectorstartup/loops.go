// SPDX-License-Identifier: BSD-3-Clause
package inspectorstartup

import (
	"context"
	"errors"
)

var errStartup = errors.New("inspector startup unavailable")

// Each loop sends one result on its own buffered channel. Only the startup
// goroutine consumes results. A nil channel needs no further join.
type loopResults struct {
	data, control, retire <-chan error
}

func (l *loopResults) first() error {
	select {
	case err := <-l.retire:
		l.retire = nil
		return err
	case err := <-l.data:
		l.data = nil
		// Retirement stops admission before writing its acknowledgement.
		// An idle DATA loop can therefore finish first. The acknowledgement
		// and control-channel close must still succeed during join.
		if err == nil {
			return nil
		}
	case <-l.control:
		l.control = nil
	}
	// An unsolicited failure has no outstanding stop request to join.
	// The caller retains this failure and drains the other listener.
	l.retire = nil
	return errStartup
}

func (l loopResults) join(ctx context.Context) error {
	if l.retire != nil {
		select {
		case err := <-l.retire:
			if err != nil {
				return errStartup
			}
		case <-ctx.Done():
			return errStartup
		}
	}
	// Listener closure can wake either accept loop with a close error.
	// Wait for both to return under the original, shared drain deadline.
	for _, pending := range []<-chan error{l.data, l.control} {
		if pending == nil {
			continue
		}
		select {
		case <-pending:
		case <-ctx.Done():
			return errStartup
		}
	}
	return ctx.Err()
}
