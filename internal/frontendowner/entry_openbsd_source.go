//go:build openbsd && aegvium_frontend_source

// SPDX-License-Identifier: BSD-3-Clause
package frontendowner

import (
	"context"
	"os/signal"
	"syscall"

	"github.com/gonz0w/aegvium/internal/offline33"
)

// Only the separately built loopback fixture admits start and timed restart.
const nativeFrontendPermitted = offline33.Enabled

func runQualifiedSource() error {
	if !nativeFrontendPermitted {
		return ErrUnavailable
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	return runPreparedSource(ctx)
}
