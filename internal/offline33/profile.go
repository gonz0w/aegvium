// SPDX-License-Identifier: BSD-3-Clause
// Package offline33 limits the isolated install experiment. It never issues
// production qualification, pairing authority or a service readiness result.
package offline33

const (
	Frontend = "127.0.0.1:18443"
	Backend  = "127.0.0.1:19445"
)

// Both the frontend and inspector independently check these fixed literals
// before compiling a proxy destination, dialing CONTROL or binding listeners.
func Pair(control string, cp uint16, data string, dp uint16) bool {
	return control == "127.0.0.1" && cp == 19443 && data == "127.0.0.1" && dp == 19444
}
