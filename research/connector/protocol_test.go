// SPDX-License-Identifier: BSD-3-Clause
package comparison

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const ordinaryBody = `{"payload":"ordinary"}`

func TestProtocolComparison(t *testing.T) {
	guest := runtime.GOOS == "openbsd"
	arm := os.Getenv("AEGVIUM_PROTOCOL_ARM")
	if guest {
		if os.Geteuid() != 32767 || os.Getenv("AEGVIUM_CONNECTOR_REPEAT") != "owned-guest" || (arm != "caddy" && arm != "companion") {
			t.Fatal("owned guest arm required")
		}
	} else {
		if arm != "" {
			t.Fatal("guest arm on host")
		}
		arm = "caddy"
	}
	root := t.TempDir()
	cert, key, ca, pool, _, _, _ := serverCertificates(t, root)
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	var effects, invalid atomic.Int32
	var expected atomic.Value
	var early atomic.Bool
	first := make(chan struct{})
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		effects.Add(1)
		data, e := io.ReadAll(io.LimitReader(r.Body, 4097))
		want := ""
		if r.Method == "POST" {
			want = ordinaryBody
		}
		if e != nil || string(data) != want || r.Host != "app.test" || r.Proto != "HTTP/1.1" || r.Method+" "+r.URL.RequestURI() != expected.Load() {
			invalid.Add(1)
		}
		for name := range r.Header {
			lower := strings.ToLower(name)
			if lower == "forwarded" || lower == "x-real-ip" || strings.HasPrefix(lower, "x-forwarded-") {
				invalid.Add(1)
			}
		}
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Path == "/finite" {
			if _, e = io.WriteString(w, "lab "); e != nil || http.NewResponseController(w).Flush() != nil {
				invalid.Add(1)
				return
			}
			select {
			case <-first:
				early.Store(true)
			case <-time.After(250 * time.Millisecond):
			case <-r.Context().Done():
				invalid.Add(1)
				return
			}
			io.WriteString(w, "backend\n")
			return
		}
		io.WriteString(w, "lab backend\n")
	})}
	go srv.Serve(backend)
	defer srv.Close()
	listen := "127.0.0.1:18120"
	if !guest {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		listen = l.Addr().String()
		l.Close()
	}
	addr := backend.Addr().String()
	route := filepath.Join(root, "routes.json")
	var cmd *exec.Cmd
	var data []byte
	ack := "ack start"
	if arm == "caddy" {
		data, err = configuredServer(serverFixtureConfig{listen: listen, plain: addr, secure: addr, cert: cert, key: key, ca: ca, storage: filepath.Join(root, "storage"), apiHost: "api.test", strict: true})
		cmd = caddyChildCommand(t, ctx, root, guest)
	} else {
		data, err = json.Marshal(map[string]any{"version": 1, "routes": []map[string]string{{"host": "app.test", "backend": "http://" + addr}}})
		cmd = exec.CommandContext(ctx, "/var/aegvium-lab-proxy", "-config", route, "-tls-cert", cert, "-tls-key", key, "-proxy-client-ip")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "AEGVIUM_LAB_PROXY=owned-guest"}
		ack = "owned lab companion ready"
	}
	if err != nil || os.WriteFile(route, data, 0600) != nil {
		t.Fatal("config")
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	joined := false
	defer func() {
		if !joined {
			cancel()
			cmd.Wait()
		}
	}()
	if arm == "caddy" {
		fmt.Fprintln(in, "start")
	}
	events := bufio.NewScanner(out)
	if !events.Scan() || events.Text() != ack {
		t.Fatal("startup")
	}
	tr := &http.Transport{DisableCompression: true, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "app.test", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, name := range []string{"ready", "initial", "reuse", "fixed", "chunked", "finite"} {
		method := "GET"
		var body io.Reader
		if name == "fixed" || name == "chunked" {
			method = "POST"
			body = strings.NewReader(ordinaryBody)
			if name == "chunked" {
				body = io.NopCloser(body)
			}
		}
		expected.Store(method + " /" + name)
		before := effects.Load()
		var reused atomic.Bool
		var calls atomic.Int32
		deadline := time.Now().Add(12 * time.Second)
		var response *http.Response
		for {
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused); calls.Add(1) }}
			req, e := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), method, "https://"+listen+"/"+name, body)
			if e != nil {
				t.Fatal(e)
			}
			req.Host = "app.test"
			req.Header.Set("User-Agent", "Aegvium owned lab")
			req.Header.Set("Accept", "*/*")
			if method == "POST" {
				req.Header.Set("Content-Type", "application/json")
			}
			response, err = client.Do(req)
			if err == nil {
				break
			}
			if name != "ready" || effects.Load() != before || time.Now().After(deadline) {
				t.Fatal(name, "transport", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if response.StatusCode != 200 || response.Proto != "HTTP/1.1" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.TLS.NegotiatedProtocol != "http/1.1" {
			response.Body.Close()
			t.Fatal(name, "status or TLS", response.StatusCode)
		}
		buf := make([]byte, 4)
		_, err = io.ReadFull(response.Body, buf)
		if name == "finite" && err == nil {
			close(first)
		}
		rest, e := io.ReadAll(io.LimitReader(response.Body, 4097))
		if response.Body.Close() != nil || err != nil || e != nil || string(buf)+string(rest) != "lab backend\n" || effects.Load() != before+1 || invalid.Load() != 0 {
			t.Fatal(name, "body, authority, identity headers or effects", invalid.Load())
		}
		if name == "ready" {
			tr.CloseIdleConnections()
			continue
		}
		if calls.Load() != 1 || reused.Load() != (arm == "caddy" && name != "initial") || response.Close != (arm == "companion") {
			t.Fatal(name, "connection disposition", calls.Load(), reused.Load(), response.Close)
		}
		fmt.Printf("PROTOCOL\t%s\t%s\t%d\t%s\t%d\t%t\t%t\t%t\n", arm, name, response.StatusCode, response.TLS.NegotiatedProtocol, effects.Load()-before, reused.Load(), response.Close, early.Load())
	}
	tr.CloseIdleConnections()
	if arm == "caddy" {
		_, err = fmt.Fprintln(in, "stop")
	} else {
		err = cmd.Process.Signal(syscall.SIGTERM)
	}
	if err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	joined = true
	if err != nil || effects.Load() != 6 || invalid.Load() != 0 || srv.Close() != nil {
		t.Fatal("shutdown or effect count", err)
	}
	fmt.Println("PROTOCOL-CLEAN", arm)
}
