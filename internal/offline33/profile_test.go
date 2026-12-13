// SPDX-License-Identifier: BSD-3-Clause
package offline33

import "testing"

func TestFixedPair(t *testing.T) {
	if !Pair("127.0.0.1", 19443, "127.0.0.1", 19444) {
		t.Fatal("missing lab pair")
	}
	for _, ip := range []string{"", "0.0.0.0", "::1", "127.0.0.2", "192.0.2.1"} {
		if Pair(ip, 19443, "127.0.0.1", 19444) || Pair("127.0.0.1", 19443, ip, 19444) {
			t.Fatal("accepted nonfixture address")
		}
	}
	if Pair("127.0.0.1", 19444, "127.0.0.1", 19443) {
		t.Fatal("swapped ports")
	}
}
