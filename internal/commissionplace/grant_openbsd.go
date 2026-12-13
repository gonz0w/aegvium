//go:build openbsd && aegvium_commission_source

// SPDX-License-Identifier: BSD-3-Clause
package commissionplace

import (
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// BootWeave retains the fresh target and peer for this package entry's lifetime.
const installerChannel = 7

type installerGrant struct {
	peer   int
	target int
}

func installerIdle() bool {
	fds := []unix.PollFd{{Fd: installerChannel, Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	return err == nil && n == 0
}

func sendInstaller(b byte) error {
	n, err := unix.SendmsgN(installerChannel, []byte{b}, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	if err != nil || n != 1 {
		return errPlacement
	}
	return nil
}

// The supervisor may hang up immediately after its acknowledgement. Consume
// queued data on POLLIN|POLLHUP. Ancillary data is allowed only for the grant.
func receiveInstaller(channel int, want byte, grant bool) (int, error) {
	fds := []unix.PollFd{{Fd: int32(channel), Events: unix.POLLIN}}
	deadline := time.Now().Add(30 * time.Second)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return -1, errPlacement
		}
		n, err := unix.Poll(fds, int(left.Milliseconds())+1)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n != 1 || fds[0].Revents&unix.POLLIN == 0 ||
			fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return -1, errPlacement
		}
		break
	}
	var data [2]byte
	control := make([]byte, unix.CmsgSpace(4))
	n, oob, flags, _, err := unix.Recvmsg(channel, data[:], control, unix.MSG_CMSG_CLOEXEC|unix.MSG_DONTWAIT)
	if err != nil {
		return -1, errPlacement
	}
	valid := n == 1 && data[0] == want && flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) == 0
	if !grant && valid && oob == 0 {
		return -1, nil
	}
	messages, err := unix.ParseSocketControlMessage(control[:oob])
	var rights []int
	for i := range messages {
		descriptors, e := unix.ParseUnixRights(&messages[i])
		if e != nil {
			valid = false
		} else {
			rights = append(rights, descriptors...)
		}
	}
	if err != nil || !grant || !valid || len(messages) != 1 || len(rights) != 1 || rights[0] < 3 {
		for _, fd := range rights {
			_ = unix.Close(fd)
		}
		return -1, errPlacement
	}
	return rights[0], nil
}

func acquireInstallerGrant() (*installerGrant, error) {
	peer := installerPeer()
	if peer <= 1 || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return nil, errPlacement
	}
	domain, e1 := unix.GetsockoptInt(installerChannel, unix.SOL_SOCKET, unix.SO_DOMAIN)
	kind, e2 := unix.GetsockoptInt(installerChannel, unix.SOL_SOCKET, unix.SO_TYPE)
	release, e3 := unix.Sysctl("kern.osrelease")
	version, e4 := unix.Sysctl("kern.version")
	if e1 != nil || domain != unix.AF_UNIX || e2 != nil || kind != unix.SOCK_STREAM ||
		e3 != nil || release != "8.0" || e4 != nil || !strings.Contains(version, "(RAMDISK_CD)") ||
		unix.Kill(peer, 0) != nil || !installerIdle() {
		return nil, errPlacement
	}
	if _, err := unix.FcntlInt(installerChannel, unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		return nil, errPlacement
	}
	if sendInstaller('G') != nil {
		return nil, errPlacement
	}
	fd, err := receiveInstaller(installerChannel, 'T', true)
	if err != nil {
		return nil, errPlacement
	}
	g := &installerGrant{peer: peer, target: fd}
	if !g.current() {
		g.closeTarget()
		return nil, errPlacement
	}
	return g, nil
}

func (g *installerGrant) current() bool {
	var supplied, root unix.Stat_t
	var fs unix.Statfs_t
	return g.target >= 3 && installerPeer() == g.peer && unix.Kill(g.peer, 0) == nil && installerIdle() &&
		unix.Fstat(g.target, &supplied) == nil && unix.Lstat("/", &root) == nil &&
		supplied.Mode == unix.S_IFDIR|0755 && supplied.Uid == 0 && supplied.Gid == 0 &&
		supplied.Dev == root.Dev && supplied.Ino == root.Ino && unix.Fstatfs(g.target, &fs) == nil &&
		fs.F_owner == 0 && fs.F_flags&unix.MNT_LOCAL != 0 && fs.F_flags&(unix.MNT_RDONLY|unix.MNT_ASYNC) == 0 &&
		unix.ByteSliceToString(fs.F_fstypename[:]) == "ffs"
}

func (g *installerGrant) closeTarget() error {
	fd := g.target
	g.target = -1
	if fd < 0 {
		return nil
	}
	return unix.Close(fd)
}

func (g *installerGrant) complete() error {
	if !g.current() || g.closeTarget() != nil || sendInstaller('C') != nil {
		return errPlacement
	}
	_, err := receiveInstaller(installerChannel, 'C', false)
	return err
}
