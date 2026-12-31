// SPDX-License-Identifier: BSD-3-Clause
package smoke

import (
	"strings"
	"testing"
)

func TestApplicationProjection(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        bool
	}{
		{"original", Request, true},
		{"normalized", "GET / HTTP/1.1\r\nhost: " + Authority + "\r\n\r\n", true},
		{"missing host", "GET / HTTP/1.1\r\n\r\n", false},
		{"unexpected field", strings.Replace(Request, "Connection", "Aegvium-Route", 1), false},
		{"incomplete", Request[:len(Request)-1], false},
		{"unexpected body", Request + "extra", false},
		{"different route", strings.Replace(Request, Authority, "other.aeg.test", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ApplicationRequest(strings.NewReader(tc.input)) != tc.want {
				t.Fatal("projection result")
			}
		})
	}
}

func TestOriginChallenge(t *testing.T) {
	challenge := strings.Repeat("1", 32)
	reply := "HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n" + challenge
	if !PublicResponse(strings.NewReader(reply), challenge) {
		t.Fatal("matching response")
	}
	for _, s := range []string{
		reply[:len(reply)-1],
		strings.Replace(reply, "200", "404", 1),
		strings.Replace(reply, challenge, strings.Repeat("2", 32), 1),
		strings.Replace(reply, "32", "31", 1),
		strings.Replace(reply, "Connection:", "Test: "+strings.Repeat("a", 4096)+"\r\nConnection:", 1),
	} {
		if PublicResponse(strings.NewReader(s), challenge) {
			t.Fatal("unexpected response accepted")
		}
	}
}
