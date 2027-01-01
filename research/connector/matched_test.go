// SPDX-License-Identifier: BSD-3-Clause
package comparison

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

type matchedRow struct {
	Arm         string  `json:"arm"`
	Phase       string  `json:"phase"`
	Processes   int     `json:"processes"`
	CPU         int64   `json:"cpu_ms"`
	RSS         int     `json:"rss_kib"`
	ConfigBytes int     `json:"config_bytes"`
	Latency     []int64 `json:"latency_us"`
	Status      []int   `json:"status"`
	Effects     int     `json:"effects"`
	Connections int     `json:"connections"`
	Reload      int64   `json:"reload_us"`
}

type matchedProcess struct {
	parent, rss int
	cpu, comm   string
}

func matchedProcesses(data string) map[int]matchedProcess {
	all := map[int]matchedProcess{}
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		id, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		parent, e1 := strconv.Atoi(f[1])
		rss, e2 := strconv.Atoi(f[2])
		if e1 != nil || e2 != nil {
			continue
		}
		all[id] = matchedProcess{parent, rss, f[3], filepath.Base(f[4])}
	}
	return all
}

// Only retain totals for the serving child and stable relayd workers.
func matchedUsage(data string, child, relay int) ([]int, int, int64, error) {
	all := matchedProcesses(data)
	ids := []int{child}
	if relay > 0 {
		if all[relay].comm != "relayd" || relay == child {
			return nil, 0, 0, errors.New("invalid relay parent")
		}
		ids = append(ids, relay)
		for i := 1; i < len(ids); i++ {
			for id, p := range all {
				if p.parent == ids[i] && p.comm == "relayd" {
					ids = append(ids, id)
				}
			}
			if len(ids) > 64 {
				return nil, 0, 0, errors.New("invalid relay tree")
			}
		}
		if len(ids) < 3 {
			return nil, 0, 0, errors.New("missing relay workers")
		}
	}
	sort.Ints(ids)
	var cpu int64
	var rss int
	for _, id := range ids {
		p, ok := all[id]
		if !ok || p.rss <= 0 {
			return nil, 0, 0, errors.New("missing process sample")
		}
		parts := strings.Split(p.cpu, ":")
		if len(parts) != 2 {
			return nil, 0, 0, errors.New("invalid CPU clock")
		}
		elapsed, err := time.ParseDuration(parts[0] + "m" + parts[1] + "s")
		if err != nil || elapsed < 0 {
			return nil, 0, 0, errors.New("invalid CPU time")
		}
		cpu += elapsed.Milliseconds()
		rss += p.rss
	}
	return ids, rss, cpu, nil
}

// Keep IDs local. A second observation can help diagnose a failure but cannot clear it.
func membershipChange(before, after []int, relay int, sample string, follow func() (string, error)) string {
	if before == nil || slices.Equal(before, after) {
		return ""
	}
	added := make(map[int]bool)
	for _, id := range after {
		if !slices.Contains(before, id) {
			added[id] = true
		}
	}
	current := matchedProcesses(sample)
	var removed, missing, renamed, detached int
	for _, id := range before {
		if slices.Contains(after, id) {
			continue
		}
		removed++
		p, ok := current[id]
		switch {
		case !ok:
			missing++
		case p.comm != "relayd":
			renamed++
		default:
			detached++
		}
	}
	direct := 0
	for id, p := range current {
		if added[id] && p.parent == relay {
			direct++
		}
	}
	summary := fmt.Sprintf("before=%d after=%d added=%d removed=%d direct_added=%d", len(before), len(after), len(added), removed, direct)
	summary += fmt.Sprintf(" missing=%d changed_command=%d outside_tree=%d", missing, renamed, detached)
	later, err := follow()
	if err != nil {
		return summary + " follow=unavailable"
	}
	current = matchedProcesses(later)
	if _, ok := current[relay]; !ok {
		return summary + " follow=unavailable"
	}
	var same, checker, other, absent int
	for id := range added {
		p, ok := current[id]
		switch {
		case !ok:
			absent++
		case p.comm == "relayd":
			same++
		case p.comm == "aegvium-lab-readycheck":
			checker++
		default:
			other++
		}
	}
	return fmt.Sprintf("%s follow=observed relay=%d checker=%d other=%d absent=%d", summary, same, checker, other, absent)
}

func TestMatchedMembership(t *testing.T) {
	const base = "20 1 100 0:00.10 relayd\n21 20 100 0:00.10 relayd\n"
	const extra = "98274 20 100 0:00.10 relayd\n"
	before := []int{10, 20, 21}
	if membershipChange(before, slices.Clone(before), 20, base, nil) != "" || membershipChange(nil, before, 20, base, nil) != "" {
		t.Fatal("stable membership")
	}
	for _, tc := range []struct {
		name                    string
		after                   []int
		follow, counts, outcome string
	}{
		{"checker", []int{10, 20, 21, 98274}, base + strings.Replace(extra, "relayd", "aegvium-lab-readycheck", 1), "added=1 removed=0 direct_added=1", "checker=1"},
		{"gone", []int{10, 20, 21, 98274}, base, "added=1 removed=0 direct_added=1", "absent=1"},
		{"replaced", []int{10, 20, 98274}, base + extra, "added=1 removed=1 direct_added=1", "relay=1"},
		{"lost", []int{10, 20}, base, "added=0 removed=1 direct_added=0", "outside_tree=1"},
		{"unavailable", []int{10, 20, 98274}, "", "added=1 removed=1 direct_added=1", "follow=unavailable"},
	} {
		calls := 0
		sample := base + extra
		if !slices.Contains(tc.after, 21) {
			sample = strings.Replace(sample, "21 20", "21 1", 1)
		}
		got := membershipChange(before, tc.after, 20, sample, func() (string, error) {
			calls++
			if tc.follow == "" {
				return "", errors.New("private failure")
			}
			return tc.follow, nil
		})
		if calls != 1 || !strings.Contains(got, tc.counts) || !strings.Contains(got, tc.outcome) || strings.Contains(got, "98274") || strings.Contains(got, "private") {
			t.Fatal(tc.name, got)
		}
	}
}

func TestMatchedUsage(t *testing.T) {
	data := "PID PPID RSS TIME COMMAND\n10 1 500 0:01.10 child\n20 1 200 0:00.10 relayd\n21 20 300 1:01.10 relayd\n22 21 100 0:00.01 check\n"
	ids, rss, cpu, err := matchedUsage(data, 10, 20)
	if err != nil || len(ids) != 3 || rss != 1000 || cpu != 62300 {
		t.Fatal(ids, rss, cpu, err)
	}
	for _, bad := range []string{"", strings.Replace(data, "0:01.10", "bad", 1), strings.Replace(data, "21 20", "21 1", 1)} {
		if _, _, _, err := matchedUsage(bad, 10, 20); err == nil {
			t.Fatal("incomplete sample accepted")
		}
	}
}

// Caddy owns a distinct process so the driver and backend costs are excluded.
func matchedChild(t *testing.T) {
	root := os.Getenv("AEGVIUM_MATCH_ROOT")
	if root == "" || os.Getenv("XDG_DATA_HOME") != filepath.Join(root, "data") {
		t.Fatal("missing private root")
	}
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		action := in.Text()
		if action == "stop" {
			if err := caddy.Stop(); err != nil {
				t.Fatal(err)
			}
			return
		}
		if action != "start" && action != "invalid" && action != "replace" && action != "rollback" {
			t.Fatal("unknown action")
		}
		raw, err := os.ReadFile(filepath.Join(root, "routes.json"))
		if err != nil {
			t.Fatal(err)
		}
		err = caddy.Load(raw, true)
		if (err != nil) != (action == "invalid") {
			t.Fatal("unexpected load result")
		}
		fmt.Println("ack", action)
	}
	t.Fatal("missing stop")
}

type matchedReply struct {
	code     int
	duration int64
	err      error
}

func caddyChildCommand(t *testing.T, ctx context.Context, root string, guest bool) *exec.Cmd {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestMatchedResources$")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "AEGVIUM_MATCH_CHILD=yes", "AEGVIUM_MATCH_ROOT=" + root, "XDG_DATA_HOME=" + filepath.Join(root, "data"), "XDG_CONFIG_HOME=" + filepath.Join(root, "config"), "NO_PROXY=*", "GOTELEMETRY=off"}
	if guest {
		cmd.Env = append(cmd.Env, "AEGVIUM_MATCH_ARM=caddy", "AEGVIUM_CONNECTOR_REPEAT=owned-guest")
	}
	return cmd
}

func TestMatchedResources(t *testing.T) {
	arm := os.Getenv("AEGVIUM_MATCH_ARM")
	guest := runtime.GOOS == "openbsd"
	if guest && arm == "" {
		t.Fatal("explicit matched arm required")
	}
	if guest && (os.Geteuid() != 32767 || os.Getenv("AEGVIUM_CONNECTOR_REPEAT") != "owned-guest") {
		t.Fatal("owned guest required")
	}
	if !guest {
		if arm != "" {
			t.Fatal("guest arm on host")
		}
		arm = "caddy"
	}
	if arm != "caddy" && arm != "companion" {
		t.Fatal("invalid arm")
	}
	if os.Getenv("AEGVIUM_MATCH_CHILD") == "yes" {
		matchedChild(t)
		return
	}
	root := t.TempDir()
	cert, key, ca, pool, valid, _, _ := serverCertificates(t, root)
	var effects, invalid atomic.Int32
	var expected atomic.Value
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		effects.Add(1)
		data, err := io.ReadAll(io.LimitReader(r.Body, 4097))
		want := ""
		if r.Method == "POST" {
			want = `{"payload":"ordinary"}`
		}
		if err != nil || string(data) != want || expected.Load() != r.Method+" "+r.Host+r.URL.Path ||
			(r.TLS != nil) != (r.Host != "app.test") {
			invalid.Add(1)
		}
		if r.URL.Path == "/held" {
			entered <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				invalid.Add(1)
			}
		}
		io.WriteString(w, "lab backend\n")
	})
	start := func(addr string, secure bool) (string, func()) {
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		if secure {
			l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{valid}, MinVersion: tls.VersionTLS12})
		}
		srv := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
		done := make(chan error, 1)
		go func() { done <- srv.Serve(l) }()
		return l.Addr().String(), func() {
			if err := srv.Close(); err != nil {
				t.Error(err)
			}
			if err := <-done; err != http.ErrServerClosed {
				t.Error(err)
			}
		}
	}
	plain, stopPlain := start("127.0.0.1:0", false)
	defer func() {
		if stopPlain != nil {
			stopPlain()
		}
	}()
	secure, stopSecure := start("127.0.0.1:0", true)
	defer func() {
		if stopSecure != nil {
			stopSecure()
		}
	}()
	listen := "127.0.0.1:18120"
	if !guest {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listen = l.Addr().String()
		l.Close()
	}
	route := filepath.Join(root, "routes.json")
	write := func(action string) int {
		host := "api.test"
		if action == "replace" {
			host = "alt.test"
		}
		var data []byte
		var err error
		if arm == "caddy" {
			data, err = configuredServer(serverFixtureConfig{listen: listen, plain: plain, secure: secure, cert: cert, key: key, ca: ca, storage: filepath.Join(root, "storage"), apiHost: host})
		} else {
			data, err = json.Marshal(map[string]any{"version": 1, "routes": []map[string]string{
				{"host": "app.test", "backend": "http://" + plain},
				{"host": host, "backend": "https://" + secure, "tls_server_name": "api.test", "tls_ca_file": ca},
			}})
		}
		if err != nil {
			t.Fatal(err)
		}
		if action == "invalid" {
			data = []byte("{")
		}
		if err = os.WriteFile(route+".new", data, 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(route+".new", route); err != nil {
			t.Fatal(err)
		}
		return len(data)
	}
	size := write("start")
	ctx, cancel := context.WithTimeout(context.Background(), 105*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	relay := 0
	if arm == "companion" {
		pem, err := os.ReadFile("/etc/ssl/aegvium-lab.crt")
		pool = x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			t.Fatal("relay CA")
		}
		pid, err := os.ReadFile("/var/aegvium-lab-path/matched.pid")
		if err != nil {
			t.Fatal(err)
		}
		relay, err = strconv.Atoi(strings.TrimSpace(string(pid)))
		if err != nil || relay <= 1 {
			t.Fatal("relay pid")
		}
		cmd = exec.CommandContext(ctx, "/var/aegvium-lab-proxy", "-config", route)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "AEGVIUM_LAB_PROXY=owned-guest"}
	} else {
		cmd = caddyChildCommand(t, ctx, root, guest)
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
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
	events := bufio.NewScanner(output)
	dispatch := func(action string) {
		if arm == "caddy" {
			_, err = fmt.Fprintln(input, action)
		} else if action != "start" {
			sig := syscall.SIGHUP
			if action == "stop" {
				sig = syscall.SIGTERM
			}
			err = cmd.Process.Signal(sig)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	ack := func(action string) {
		want := "ack " + action
		if arm == "companion" {
			want = "owned lab reload accepted"
			if action == "invalid" {
				want = "owned lab reload rejected"
			}
			if action == "start" {
				want = "owned lab companion ready"
			}
		}
		if !events.Scan() || events.Text() != want {
			t.Fatal("missing service acknowledgement", action)
		}
	}
	dispatch("start")
	ack("start")
	var connections atomic.Int32
	dialer := net.Dialer{Timeout: time.Second}
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: &tls.Config{ServerName: "app.test", RootCAs: pool, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err == nil {
			connections.Add(1)
		}
		return conn, err
	}}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	call := func(host, path string) matchedReply {
		method, body := "GET", ""
		if path == "/body" {
			method, body = "POST", `{"payload":"ordinary"}`
		}
		expected.Store(method + " " + host + path)
		before := effects.Load()
		req, err := http.NewRequestWithContext(ctx, method, "https://"+listen+path, strings.NewReader(body))
		if err != nil {
			return matchedReply{err: err}
		}
		req.Host = host
		req.Header.Set("User-Agent", "Aegvium owned lab")
		req.Header.Set("Accept", "*/*")
		if method == "POST" {
			req.Header.Set("Content-Type", "application/json")
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return matchedReply{err: err}
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
		resp.Body.Close()
		if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || resp.Proto != "HTTP/1.1" || len(data) > 8192 || resp.StatusCode == 200 && string(data) != "lab backend\n" {
			err = errors.New("response mismatch")
		}
		wantEffects := int32(0)
		if resp.StatusCode == 200 {
			wantEffects = 1
		}
		if effects.Load()-before != wantEffects {
			err = errors.New("per-request backend effect mismatch")
		}
		return matchedReply{resp.StatusCode, time.Since(start).Microseconds(), err}
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		probe := call("unknown.test", "/probe")
		if probe.err == nil && probe.code == 421 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("readiness deadline")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if effects.Load() != 0 {
		t.Fatal("unexpected readiness effect")
	}
	var sampleIDs []int
	var row matchedRow
	begin := func(phase string) {
		row = matchedRow{Arm: arm, Phase: phase, Effects: -int(effects.Load()), Connections: -int(connections.Load())}
	}
	record := func(reply matchedReply, want int) {
		if reply.err != nil || reply.code != want {
			t.Fatal("unexpected matched response", row.Phase, reply.code, want, reply.err)
		}
		row.Status = append(row.Status, reply.code)
		row.Latency = append(row.Latency, reply.duration)
	}
	finish := func(want int) {
		row.Effects += int(effects.Load())
		row.Connections += int(connections.Load())
		if row.Effects != want || invalid.Load() != 0 || row.Connections != len(row.Status) {
			t.Fatal("effect or connection mismatch", row.Phase, row.Effects, row.Connections)
		}
		row.ConfigBytes = size
		if guest {
			data, err := exec.CommandContext(ctx, "/bin/ps", "-A", "-o", "pid,ppid,rss,time,comm").Output()
			if err != nil {
				t.Fatal(err)
			}
			ids, rss, cpu, err := matchedUsage(string(data), cmd.Process.Pid, relay)
			if err != nil {
				t.Fatal(err)
			}
			if change := membershipChange(sampleIDs, ids, relay, string(data), func() (string, error) {
				follow, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				snapshot, err := exec.CommandContext(follow, "/bin/ps", "-A", "-o", "pid,ppid,rss,time,comm").Output()
				return string(snapshot), err
			}); change != "" {
				fmt.Printf("MATCHED-CHANGE arm=%s phase=%s %s\n", arm, row.Phase, change)
				t.Fatal("serving processes changed")
			}
			sampleIDs = ids
			row.Processes, row.RSS, row.CPU = len(ids), rss, cpu
			raw, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Println("MATCHED", string(raw))
		}
	}
	reload := func(action string) {
		n := write(action)
		if action != "invalid" {
			size = n
		}
		start := time.Now()
		dispatch(action)
		if action == "replace" {
			close(release)
		}
		ack(action)
		row.Reload = time.Since(start).Microseconds()
	}
	begin("warm")
	record(call("app.test", "/ok"), 200)
	finish(1)
	begin("steady")
	for i := 0; i < 8; i++ {
		record(call("app.test", "/ok"), 200)
		record(call("app.test", "/body"), 200)
	}
	finish(16)
	begin("rejected")
	reload("invalid")
	record(call("api.test", "/ok"), 200)
	finish(1)
	begin("replacement")
	held := make(chan matchedReply, 1)
	go func() { held <- call("api.test", "/held") }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("old request did not reach backend")
	}
	reload("replace")
	record(<-held, 200)
	record(call("alt.test", "/ok"), 200)
	record(call("api.test", "/ok"), 421)
	finish(2)
	begin("rollback")
	reload("rollback")
	record(call("api.test", "/ok"), 200)
	record(call("alt.test", "/ok"), 421)
	finish(1)
	begin("outage")
	stopPlain()
	stopPlain = nil
	record(call("app.test", "/ok"), 502)
	finish(0)
	begin("recovery")
	_, stopPlain = start(plain, false)
	record(call("app.test", "/ok"), 200)
	finish(1)
	dispatch("stop")
	input.Close()
	for events.Scan() {
		if events.Text() != "PASS" {
			t.Fatal("unexpected shutdown output")
		}
	}
	if err = events.Err(); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	joined = true
	if err != nil {
		t.Fatal(err)
	}
	stopPlain()
	stopPlain = nil
	stopSecure()
	stopSecure = nil
	addresses := []string{plain, secure}
	if arm == "caddy" {
		addresses = append(addresses, listen)
	} else {
		addresses = append(addresses, "127.0.0.1:18084", "127.0.0.1:18085")
	}
	for _, addr := range addresses {
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal("listener cleanup", err)
		}
		l.Close()
	}
	if err = os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("private assets remain")
	}
	if guest {
		fmt.Println("MATCHED-CLEAN", arm)
	}
}
