//go:build openbsd && amd64 && aegvium_offline33 && aegvium_smoke_test

// SPDX-License-Identifier: BSD-3-Clause
// Command smoke is never packaged. Both roles run as a separate unprivileged
// fixture user with a private working directory in a NIC-free lab VM.
package main

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/gonz0w/aegvium/internal/offline33"
	smoke "github.com/gonz0w/aegvium/tools/offline33smoke"
	"golang.org/x/sys/unix"
)

func isolated() bool {
	if !offline33.Enabled || os.Getuid() == 0 || os.Geteuid() != os.Getuid() || os.Getgid() != os.Getegid() {
		return false
	}
	var st unix.Stat_t
	if unix.Stat(".", &st) != nil || st.Mode != unix.S_IFDIR|0700 || int(st.Uid) != os.Getuid() {
		return false
	}
	release, err := unix.Sysctl("kern.osrelease")
	if err != nil || release != "8.0" {
		return false
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	loop := false
	for _, v := range interfaces {
		switch v.Name {
		case "lo0":
			loop = v.Flags&net.FlagLoopback != 0
		case "enc0", "pflog0":
		default:
			return false
		}
	}
	return loop
}

func main() {
	if len(os.Args) != 2 || !isolated() {
		os.Exit(77)
	}
	switch os.Args[1] {
	case "prepare":
		prepare()
	case "check":
		if stage := exchange(); stage != "" {
			fmt.Fprintln(os.Stderr, "offline33 failed", stage)
			os.Exit(1)
		}
		fmt.Println("offline33 public_tls=ok backend_mtls=ok projection=ok response=ok")
	default:
		os.Exit(77)
	}
}

// Read only the probe's own four files. It never needs appliance private keys.
func material(name string) []byte {
	fd, err := unix.Open(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0400 || st.Nlink != 1 || int(st.Uid) != os.Getuid() || st.Size < 1 || st.Size > 16384 {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || int64(len(b)) != st.Size {
		return nil
	}
	return b
}

func pool(name string) *x509.CertPool {
	cert, err := x509.ParseCertificate(material(name))
	if err != nil || !cert.IsCA {
		return nil
	}
	p := x509.NewCertPool()
	p.AddCert(cert)
	return p
}

func exchange() string {
	app, clients := pool("public.der"), pool("client.der")
	key, err := tls.X509KeyPair(material("backend.pem"), material("backend.key"))
	if err != nil || app == nil || clients == nil {
		return "material"
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return "challenge"
	}
	challenge := hex.EncodeToString(nonce[:])
	until := time.Now().Add(15 * time.Second)
	address, err := net.ResolveTCPAddr("tcp4", offline33.Backend)
	if err != nil {
		return "address"
	}
	ln, err := net.ListenTCP("tcp4", address)
	if err != nil {
		return "listen"
	}
	defer ln.Close()
	if ln.SetDeadline(until) != nil {
		return "deadline"
	}
	result := make(chan string, 1)
	go func() { result <- serve(ln, until, clients, key, challenge) }()
	front := client(until, app, challenge)
	ln.Close()
	back := <-result
	if back != "" && back != "accept" {
		return back
	}
	if front != "" {
		return front
	}
	return back
}

func serve(ln *net.TCPListener, until time.Time, clients *x509.CertPool, key tls.Certificate, challenge string) string {
	raw, err := ln.AcceptTCP()
	if err != nil {
		return "accept"
	}
	ln.Close()
	defer raw.Close()
	if raw.SetDeadline(until) != nil {
		return "backend-deadline"
	}
	conn := tls.Server(raw, &tls.Config{
		Certificates: []tls.Certificate{key}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true,
	})
	if conn.Handshake() != nil {
		return "backend-tls"
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if state.ServerName != smoke.BackendName || state.NegotiatedProtocol != "http/1.1" || len(state.VerifiedChains) == 0 || state.PeerCertificates[0].VerifyHostname(smoke.ClientName) != nil {
		return "backend-role"
	}
	if !smoke.ApplicationRequest(conn) {
		return "projection"
	}
	if _, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(challenge), challenge); err != nil {
		return "backend-reply"
	}
	return ""
}

func client(until time.Time, roots *x509.CertPool, challenge string) string {
	dialer := net.Dialer{Deadline: until}
	raw, err := dialer.Dial("tcp4", offline33.Frontend)
	if err != nil {
		return "public-connect"
	}
	defer raw.Close()
	if raw.SetDeadline(until) != nil {
		return "public-deadline"
	}
	conn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: smoke.PublicName, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
	if conn.Handshake() != nil || conn.ConnectionState().NegotiatedProtocol != "http/1.1" {
		return "public-tls"
	}
	defer conn.Close()
	if _, err = io.WriteString(conn, smoke.Request); err != nil {
		return "public-write"
	}
	if !smoke.PublicResponse(conn, challenge) {
		return "public-response"
	}
	return ""
}
