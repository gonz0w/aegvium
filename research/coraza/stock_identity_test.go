// SPDX-License-Identifier: BSD-3-Clause
package spike

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// Keep the exact tuple first so an address-only match cannot prove the port.
const stockIdentityRules = labDirectives + `SecRule REMOTE_ADDR "@ipMatch 127.0.0.2" "id:1003011,phase:1,deny,status:452,nolog,chain"
SecRule REMOTE_PORT "@eq 24001" "t:none"
SecRule REMOTE_ADDR "@ipMatch 127.0.0.2" "id:1003012,phase:1,deny,status:451,nolog"
`

func TestStockClientIdentity(t *testing.T) {
	guest := runtime.GOOS == "openbsd"
	if guest && (os.Geteuid() != 32767 || os.Getenv("AEGVIUM_STOCK_IDENTITY") != "owned-guest") {
		t.Fatal("owned guest required")
	}
	_, _, cert, roots := tlsPathMaterial(t)
	var effects atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		effects.Add(1)
		if r.Method != "GET" || r.Host != "app.test" || r.URL.RequestURI() != "/" {
			w.WriteHeader(500)
			return
		}
		io.WriteString(w, "observed\n")
	}))
	defer backend.Close()
	ingress := netip.MustParseAddrPort("127.0.0.1:18120")
	for _, enabled := range []bool{false, true} {
		func() {
			profile := LabProfile{DataAddress: "127.0.0.1:0", HealthAddress: "127.0.0.1:0", Ingress: ingress, FrontendCertificate: cert, ProxyClientIP: enabled, Routes: []LabRoute{{Host: "app.test", Backend: backend.URL}}}
			if guest {
				profile.DataAddress = "127.0.0.1:18084"
				profile.HealthAddress = "127.0.0.1:18085"
			}
			f, err := startLabProxy(profile, stockIdentityRules)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := f.Close(); err != nil {
					t.Error("identity stop")
				}
			}()
			// Allow the one-second relayd health check to observe each fresh listener.
			if guest {
				time.Sleep(4 * time.Second)
			}
			check := func(label, ip string, port, want int, delta int32) {
				t.Helper()
				before := effects.Load()
				dst := f.DataAddr
				dial := net.Dialer{Timeout: 2 * time.Second}
				client := &net.TCPAddr{IP: net.ParseIP(ip), Port: port}
				if guest {
					dst = ingress.String()
					dial.LocalAddr = client
				}
				c, e := dial.Dial("tcp4", dst)
				if e != nil {
					t.Fatal("identity connection", label)
				}
				defer c.Close()
				if e = c.SetDeadline(time.Now().Add(5 * time.Second)); e != nil {
					t.Fatal("deadline")
				}
				if guest {
					if c.LocalAddr().String() != client.String() {
						t.Fatal("client binding")
					}
				} else if _, e = fmt.Fprintf(c, "PROXY TCP4 %s 127.0.0.1 %d 18120\r\n", ip, port); e != nil {
					t.Fatal("host setup")
				}
				tc := tls.Client(c, &tls.Config{RootCAs: roots, ServerName: "app.test", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
				if e = tc.Handshake(); e != nil || len(tc.ConnectionState().VerifiedChains) == 0 || tc.ConnectionState().NegotiatedProtocol != "http/1.1" {
					t.Fatal("identity TLS", label)
				}
				req, _ := http.NewRequest("GET", "https://app.test/", nil)
				req.Close = true
				if e = req.Write(tc); e != nil {
					t.Fatal("identity write")
				}
				resp, e := http.ReadResponse(bufio.NewReader(tc), req)
				if e != nil {
					t.Fatal("identity response", label)
				}
				body, e := io.ReadAll(io.LimitReader(resp.Body, 4097))
				closeErr := resp.Body.Close()
				observed := effects.Load() - before
				if e != nil || closeErr != nil || len(body) > 4096 || resp.Proto != "HTTP/1.1" || resp.StatusCode != want || observed != delta || (delta == 1 && string(body) != "observed\n") {
					t.Fatalf("identity %s status=%d effects=%d", label, resp.StatusCode, observed)
				}
				fmt.Printf("PROTOCOL-IDENTITY\t%s\t%d\t%d\n", label, resp.StatusCode, observed)
			}
			if !enabled {
				check("default", "127.0.0.2", 24000, 200, 1)
				return
			}
			check("tuple", "127.0.0.2", 24001, 452, 0)
			check("address", "127.0.0.2", 24002, 451, 0)
			check("recovery", "127.0.0.1", 24003, 200, 1)
		}()
	}
}
