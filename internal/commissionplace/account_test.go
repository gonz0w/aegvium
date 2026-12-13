// SPDX-License-Identifier: BSD-3-Clause
package commissionplace

import (
	"strings"
	"testing"
)

func TestFreshAccountReadback(t *testing.T) {
	// Opaque locked synthetic records only, no real account lookup or credentials.
	master := "root:*:0:0::0:0:System:/root:/bin/ksh\n_aegvium:*:456:456::0:0:Aegvium inspector:/var/empty:/sbin/nologin\n"
	group := "wheel:*:0:root\n_aegvium:*:456:\n"
	if gid, e := accountIdentity(master, group); e != nil || gid != 456 {
		t.Fatal("fresh dedicated identity refused")
	}
	for _, bad := range []string{
		strings.Replace(master, ":456:456:", ":0:0:", 1),
		strings.Replace(master, ":456:456:", ":0456:0456:", 1),
		strings.Replace(master, ":456:456:", ":456:457:", 1),
		strings.Replace(master, "_aegvium:*:", "_aegvium:unlocked:", 1),
		strings.Replace(master, "/sbin/nologin", "/bin/ksh", 1),
		strings.Replace(master, "/var/empty", "/home/other", 1),
		master + "_aegvium:*:456:456::0:0:Aegvium inspector:/var/empty:/sbin/nologin\n",
		master + "other:*:456:789::0:0:Other:/var/empty:/sbin/nologin\n",
		master + "other:*:0456:789::0:0:Other:/var/empty:/sbin/nologin\n",
		master + "other:*:789:0456::0:0:Other:/var/empty:/sbin/nologin\n",
		master + "other:malformed\n",
	} {
		if _, e := accountIdentity(bad, group); e == nil {
			t.Fatal("unsafe account readback accepted")
		}
	}
	for _, bad := range []string{
		"wheel:*:0:root\n", group + "other:*:456:\n", group + "other:*:789:_aegvium\n",
		group + "_aegvium:*:456:\n", strings.Replace(group, "456:", "456:other", 1),
		group + "other:*:0456:\n",
		strings.Repeat("x", 262145),
	} {
		if _, e := accountIdentity(master, bad); e == nil {
			t.Fatal("unsafe group readback accepted")
		}
	}
}

func TestFrontendPackageAccountIsSeparateAndNeverInvented(t *testing.T) {
	master := "root:*:0:0::0:0:System:/root:/bin/ksh\n_aegvium:*:456:456::0:0:Aegvium inspector:/var/empty:/sbin/nologin\n_haproxy:*:604:604::0:0:HAProxy Daemon:/var/haproxy:/sbin/nologin\n"
	group := "wheel:*:0:root\n_aegvium:*:456:\n_haproxy:*:604:\n"
	if !frontendAccountIdentity(master, group) {
		t.Fatal("existing fixed package principal refused")
	}
	for _, bad := range []string{
		strings.Replace(master, "_haproxy:*:604:604:", "_haproxy:*:456:456:", 1),
		strings.Replace(master, "_haproxy:*:604:604:", "_haproxy:*:0604:0604:", 1),
		strings.Replace(master, "_haproxy:*:", "_haproxy:unlocked:", 1),
		master + "alias:*:604:789::0:0:Alias:/var/empty:/sbin/nologin\n",
		master + "alias:*:789:0604::0:0:Alias:/var/empty:/sbin/nologin\n",
		strings.Replace(master, "/var/haproxy:", "/var/empty:", 1),
		strings.Replace(master, "/var/haproxy:/sbin/nologin", "/var/haproxy:/bin/ksh", 1),
	} {
		if frontendAccountIdentity(bad, group) {
			t.Fatal("unsafe package account accepted")
		}
	}
	for _, bad := range []string{"", group + "other:*:789:_haproxy\n", group + "other:*:604:\n", strings.Replace(group, "604:\n", "604:other\n", 1)} {
		if frontendAccountIdentity(master, bad) {
			t.Fatal("unsafe package group accepted")
		}
	}
}
