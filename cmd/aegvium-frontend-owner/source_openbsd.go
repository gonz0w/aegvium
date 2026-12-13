//go:build openbsd && aegvium_frontend_source

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"github.com/gonz0w/aegvium/internal/frontendowner"
	"os"
)

// The default entry refuses. Only the isolated build admits the fixed
// loopback operations. No command-line argument enables the profile.
func main() {
	if len(os.Args) == 3 && os.Args[1] == "prepare-successor-before" {
		if frontendowner.PrepareSuccessorBeforeSource(os.Args[2]) != nil {
			os.Exit(77)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "prepare-successor" {
		if frontendowner.PrepareSuccessorSource() != nil {
			os.Exit(77)
		}
		return
	}
	if len(os.Args) != 1 || frontendowner.RunSource() != nil {
		os.Exit(77)
	}
}
