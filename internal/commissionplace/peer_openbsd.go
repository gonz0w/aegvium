//go:build openbsd && amd64 && cgo && aegvium_commission_source

// SPDX-License-Identifier: BSD-3-Clause
package commissionplace

/*
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>

// OpenBSD exposes the PID and effective credentials together as sockpeercred.
static pid_t installer_peer(int fd) {
	struct sockpeercred peer;
	socklen_t n = sizeof(peer);
	if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &n) != 0 ||
	    n != sizeof(peer) || peer.uid != 0 || peer.gid != 0 ||
	    peer.pid <= 1 || peer.pid == getpid())
		return -1;
	return peer.pid;
}
*/
import "C"

func installerPeer() int { return int(C.installer_peer(installerChannel)) }
