//go:build !aegvium_offline33 || !openbsd || !amd64

// SPDX-License-Identifier: BSD-3-Clause
package offline33

// Regular packages and all other targets have no runtime activation input.
const Enabled = false
