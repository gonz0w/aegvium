//go:build openbsd && amd64 && aegvium_offline33 && aegvium_smoke_test

// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/gonz0w/aegvium/internal/commission"
	"github.com/gonz0w/aegvium/internal/offline33"
	smoke "github.com/gonz0w/aegvium/tools/offline33smoke"
)

func check(e error) {
	if e != nil {
		fmt.Fprintln(os.Stderr, "offline33 preparation failed")
		os.Exit(1)
	}
}

func key() *ecdsa.PrivateKey {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(e)
	return k
}

func pemBytes(t string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: t, Bytes: b}) }

type pair struct{ root, cert, private []byte }

func identity(name string, client bool) pair {
	now := time.Now().UTC()
	ca, k := key(), key()
	a := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Transient " + name},
		IsCA:                  true,
		BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour),
	}
	root, e := x509.CreateCertificate(rand.Reader, &a, &a, &ca.PublicKey, ca)
	check(e)
	anchor, e := x509.ParseCertificate(root)
	check(e)
	mode := x509.ExtKeyUsageServerAuth
	if client {
		mode = x509.ExtKeyUsageClientAuth
	}
	l := x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: name},
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{mode}, DNSNames: []string{name},
		NotBefore: a.NotBefore, NotAfter: now.Add(48 * time.Hour),
	}
	der, e := x509.CreateCertificate(rand.Reader, &l, anchor, &k.PublicKey, ca)
	check(e)
	cert, e := x509.ParseCertificate(der)
	check(e)
	pool := x509.NewCertPool()
	pool.AddCert(anchor)
	_, e = cert.Verify(x509.VerifyOptions{DNSName: name, Roots: pool, KeyUsages: []x509.ExtKeyUsage{mode}})
	check(e)
	secret, e := x509.MarshalPKCS8PrivateKey(k)
	check(e)
	return pair{root, pemBytes("CERTIFICATE", der), pemBytes("PRIVATE KEY", secret)}
}

func sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func put(name string, b []byte) {
	file, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	check(err)
	_, err = file.Write(b)
	check(err)
	check(file.Close())
}

// prepare builds one synthetic AGPAIR2 fixture. The probe files stay outside
// the instance tree consumed by the BootWeave site composer.
func prepare() {
	check(os.Mkdir("probe", 0700))
	check(os.Mkdir("instance", 0700))
	check(os.Chdir("instance"))
	check(os.Mkdir("roles", 0700))
	check(os.Mkdir("frontend", 0700))
	const inspect = "inspector.aeg.test"
	const front = "front.aeg.test"
	const pub = smoke.PublicName
	const back = smoke.BackendName
	const peer = smoke.ClientName
	inspector := identity(inspect, false)
	frontend := identity(front, true)
	public := identity(pub, false)
	backend := identity(back, false)
	client := identity(peer, true)
	var r [16]byte
	_, e := rand.Read(r[:])
	check(e)
	gen := hex.EncodeToString(r[:])
	var x bytes.Buffer
	u16 := func(n int) { check(binary.Write(&x, binary.BigEndian, uint16(n))) }
	short := func(v string) { x.WriteByte(byte(len(v))); x.WriteString(v) }
	field := func(v string) { u16(len(v)); x.WriteString(v) }
	// Fixed one-route descriptor and policy pin from the #33 bundled fixture.
	x.WriteString("AGPAIR2\n" + gen + "M2-H1/3")
	x.WriteByte(1)
	short("app")
	field(pub)
	u16(18443)
	x.WriteString("60bd9c673606ad0f314bb11f58eca4e981872f1f7123f3cb0e8fade8bd77943c")
	x.WriteByte(1)
	field(front)
	short("127.0.0.1")
	u16(19443)
	short("127.0.0.1")
	u16(19444)
	field(inspect)
	x.Write(sum(inspector.root))
	x.Write(sum(frontend.root))
	for _, n := range []uint32{4096, 5120, 2048, 4096, 4096} {
		check(binary.Write(&x, binary.BigEndian, n))
	}
	x.Write([]byte{4, 8})
	snap := bytes.Clone(x.Bytes())
	x.Reset()
	// Tie the backend descriptor to this exact public snapshot.
	x.WriteString("AGBACK1\n" + gen)
	x.Write(sum(snap))
	field(peer)
	x.Write(sum(client.root))
	x.WriteByte(1)
	short("app")
	short("127.0.0.1")
	u16(19445)
	field(back)
	x.Write(sum(backend.root))
	_, e = commission.RoleFiles(snap)
	check(e)
	_, e = commission.BackendFiles(snap, x.Bytes())
	check(e)
	_, _, e = commission.FrontendFiles(snap, front, offline33.Frontend)
	check(e)
	put("../probe/backend.pem", backend.cert)
	put("../probe/backend.key", backend.private)
	put("../probe/client.der", client.root)
	put("../probe/public.der", public.root)
	put("pair.snapshot", snap)
	put("frontend-mode", []byte("bundled\n"))
	put("roles/server.der", inspector.root)
	put("roles/cert.pem", inspector.cert)
	put("roles/key.pem", inspector.private)
	put("roles/client-"+hex.EncodeToString(sum(frontend.root))+".der", frontend.root)
	put("roles/backend.conf", x.Bytes())
	put("roles/backend-cert.pem", client.cert)
	put("roles/backend-key.pem", client.private)
	put("roles/backend-client-root.der", client.root)
	put("roles/backend-"+hex.EncodeToString(sum(backend.root))+".der", backend.root)
	put("frontend/frontend-listen", []byte(offline33.Frontend))
	put("frontend/frontend-role", []byte(front))
	put("frontend/inspector-root.pem", pemBytes("CERTIFICATE", inspector.root))
	put("frontend/server.der", inspector.root)
	put("frontend/client.der", frontend.root)
	put("frontend/frontend.pem", append(frontend.cert, frontend.private...))
	put("frontend/public.pem", append(public.cert, public.private...))
	fmt.Println("offline33 instance=ready probe=ready")
}
