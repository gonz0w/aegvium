//go:build openbsd && (!amd64 || !cgo) && aegvium_commission_source

// SPDX-License-Identifier: BSD-3-Clause
package commissionplace

// The admitted installer is OpenBSD 8.0 amd64. Its peer check needs base libc.
func installerPeer() int { return -1 }
