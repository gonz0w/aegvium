// SPDX-License-Identifier: BSD-3-Clause
// Package smoke checks the single benign exchange in the offline #33 VM.
// It does not listen, load credentials or authorize an application request.
package smoke

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strings"
)

const (
	PublicName  = "app.aeg.test"
	BackendName = "backend.aeg.test"
	ClientName  = "client.aeg.test"
	Authority   = PublicName + ":18443"
	Request     = "GET / HTTP/1.1\r\nHost: " + Authority + "\r\nConnection: close\r\n\r\n"
)

// Check the raw field set before normalization. No internal routing or address
// fields belong at the application. HAProxy may change field case and order.
func ApplicationRequest(r io.Reader) bool {
	in := bufio.NewReaderSize(io.LimitReader(r, 4096), 4096)
	line, err := in.ReadString('\n')
	if err != nil || line != "GET / HTTP/1.1\r\n" {
		return false
	}
	var host, closeSeen bool
	for {
		line, err = in.ReadString('\n')
		if err != nil {
			return false
		}
		switch {
		case line == "\r\n":
			return host && in.Buffered() == 0
		case !host && strings.EqualFold(line, "Host: "+Authority+"\r\n"):
			host = true
		case !closeSeen && strings.EqualFold(line, "Connection: close\r\n"):
			closeSeen = true
		default:
			return false
		}
	}
}

// Only the authenticated backend receives the fresh challenge to return.
// Bound the entire reply, including headers, and require a definite length.
func PublicResponse(r io.Reader, challenge string) bool {
	if len(challenge) != 32 {
		return false
	}
	in := bufio.NewReader(io.LimitReader(r, 4096))
	resp, err := http.ReadResponse(in, &http.Request{Method: http.MethodGet})
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.Proto != "HTTP/1.1" || resp.StatusCode != http.StatusOK || resp.ContentLength != int64(len(challenge)) || len(resp.TransferEncoding) != 0 {
		return false
	}
	body, err := io.ReadAll(resp.Body)
	return err == nil && bytes.Equal(body, []byte(challenge))
}
