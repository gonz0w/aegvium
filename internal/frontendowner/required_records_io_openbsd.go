//go:build openbsd && aegvium_frontend_source

// SPDX-License-Identifier: BSD-3-Clause
package frontendowner

import (
	"bytes"
	"crypto/sha256"

	"golang.org/x/sys/unix"
)

// These fixed record operations deliberately do not use h.live/open/stat. Late
// actual cleanup retains its original physical authority, without granting more
// shutdown time. Only existing pre-birth and proved-clean callers reach them.
func (h *history) requiredFailure() error {
	h.uncertain = true
	return h.fail(ErrUnavailable)
}
func (h *history) requiredDirectory() (fileFacts, error) {
	if h.uncertain || h.historyDir.fd() < 3 || h.lock.fd() < 3 {
		return fileFacts{}, ErrUnavailable
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(h.historyDir.fd(), &st) != nil || !protected(facts(&st), true, 0700) || unix.Fstatfs(h.historyDir.fd(), &fs) != nil || string(bytes.TrimRight(fs.F_fstypename[:], "\x00")) != "ffs" || fs.F_flags&unix.MNT_RDONLY != 0 {
		return fileFacts{}, ErrUnavailable
	}
	return facts(&st), nil
}
func (h *history) requiredFileFacts(f *heldFile) (fileFacts, error) {
	if f.fd() < 3 || h.historyDir.fd() < 3 {
		return fileFacts{}, ErrUnavailable
	}
	var held, named unix.Stat_t
	if unix.Fstat(f.fd(), &held) != nil || unix.Fstatat(h.historyDir.fd(), "security.records", &named, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return fileFacts{}, ErrUnavailable
	}
	a, b := facts(&held), facts(&named)
	if !protected(a, false, 0600) || a.size != requiredRecordBytes || !sameFile(a, b) {
		return fileFacts{}, ErrUnavailable
	}
	return a, nil
}
func (h *history) openRequiredRecords(write bool) (*heldFile, fileFacts, fileFacts, error) {
	dir, e := h.requiredDirectory()
	if e != nil {
		return nil, fileFacts{}, dir, h.requiredFailure()
	}
	var named unix.Stat_t
	if unix.Fstatat(h.historyDir.fd(), "security.records", &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !protected(facts(&named), false, 0600) || named.Size != requiredRecordBytes {
		return nil, fileFacts{}, dir, h.requiredFailure()
	}
	flags := unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if write {
		flags = flags&^unix.O_RDONLY | unix.O_RDWR
	}
	fd, e := unix.Openat(h.historyDir.fd(), "security.records", flags, 0)
	if e != nil {
		return nil, fileFacts{}, dir, h.requiredFailure()
	}
	f, e := h.hold(fd, "frontend-required-records")
	if e != nil {
		// The actual acquisition owns even a low returned descriptor. Consume
		// one close attempt; retain f/its close error rather than reuse its number.
		if fd >= 0 && fd < 3 && f != nil && f.file != nil && !f.closed {
			_ = f.close()
		}
		return f, fileFacts{}, dir, h.requiredFailure()
	}
	st, e := h.requiredFileFacts(f)
	after, de := h.requiredDirectory()
	if e != nil || de != nil || !sameFile(st, facts(&named)) || !sameFile(dir, after) {
		return f, st, dir, h.requiredFailure()
	}
	return f, st, dir, nil
}
func (h *history) readRequiredRecords(f *heldFile, want fileFacts, out *[requiredRecordBytes]byte) error {
	before, e := h.requiredFileFacts(f)
	if e != nil || !sameFile(before, want) {
		return h.requiredFailure()
	}
	n, e := unix.Pread(f.fd(), out[:], 0)
	after, ae := h.requiredFileFacts(f)
	if n != len(out) || e != nil || ae != nil || !sameFile(before, after) {
		return h.requiredFailure()
	}
	return nil
}

// One actual segment write, one fsync and one bounded readback. Any uncertain
// result seals this invocation; there is no write continuation or retry.
func (h *history) commitRequiredSegment(f *heldFile, segment int) error {
	if h.requiredRecords == nil || segment < 0 || segment > 1 {
		return h.requiredFailure()
	}
	before, e := h.requiredFileFacts(f)
	dir, de := h.requiredDirectory()
	if e != nil || de != nil || !sameFile(before, h.requiredFacts) || !sameFile(dir, h.requiredDirFacts) {
		return h.requiredFailure()
	}
	data := h.requiredRecords.raw[segment*requiredSegmentBytes : (segment+1)*requiredSegmentBytes]
	n, e := unix.Pwrite(f.fd(), data, int64(segment*requiredSegmentBytes))
	if n != len(data) || e != nil || unix.Fsync(f.fd()) != nil {
		return h.requiredFailure()
	}
	var readback [requiredSegmentBytes]byte
	n, e = unix.Pread(f.fd(), readback[:], int64(segment*requiredSegmentBytes))
	after, ae := h.requiredFileFacts(f)
	dir, de = h.requiredDirectory()
	if n != len(readback) || e != nil || ae != nil || de != nil || !bytes.Equal(data, readback[:]) || !successorSamePlacement(before, after) || !sameFile(dir, h.requiredDirFacts) {
		return h.requiredFailure()
	}
	h.requiredFacts = after
	return nil
}
func (h *history) admitRequiredRecords() error {
	if h.requiredAttempted || !h.live() || !h.consumed || !h.frontendLive() || h.launchCommitted || h.child != nil {
		return h.requiredFailure()
	}
	h.requiredAttempted = true
	f, st, dir, e := h.openRequiredRecords(true)
	if e != nil {
		return e
	}
	var raw [requiredRecordBytes]byte
	if h.readRequiredRecords(f, st, &raw) != nil {
		return h.requiredFailure()
	}
	data, ok := requiredAdmissionData(&raw, h.stateRecord, h.record)
	if !ok {
		return h.requiredFailure()
	}
	h.requiredRecords, h.requiredFacts, h.requiredDirFacts = data, st, dir
	if !data.appendIntentData() || h.commitRequiredSegment(f, data.active) != nil {
		return h.requiredFailure()
	}
	if f.close() != nil {
		return h.requiredFailure()
	}
	h.requiredAdmitted = true
	return nil
}
func (h *history) cleanRequiredRecords() error {
	// Called only after finishLaunchHistory's actual original-child/no-birth
	// and nonstorage closure checks, before its interlock C publication.
	if h.requiredCleanAttempted || !h.requiredAdmitted || h.requiredRecords == nil || !h.launchCommitted || h.uncertain {
		return h.requiredFailure()
	}
	h.requiredCleanAttempted = true
	f, st, dir, e := h.openRequiredRecords(true)
	if e != nil || !sameFile(st, h.requiredFacts) || !sameFile(dir, h.requiredDirFacts) {
		return h.requiredFailure()
	}
	var raw [requiredRecordBytes]byte
	if h.readRequiredRecords(f, st, &raw) != nil || raw != h.requiredRecords.raw {
		return h.requiredFailure()
	}
	active := h.requiredRecords.active
	if !h.requiredRecords.appendCleanData() || h.commitRequiredSegment(f, active) != nil {
		return h.requiredFailure()
	}
	rotate, ok := h.requiredRecords.rotateCleanData()
	if !ok || rotate && h.commitRequiredSegment(f, h.requiredRecords.active) != nil {
		return h.requiredFailure()
	}
	if f.close() != nil {
		return h.requiredFailure()
	}
	h.requiredAdmitted = false
	return nil
}

// Normal successor preflight validates necessary clean data under the existing
// writer lock. No event, generation, file or physical-cleanup issuer is created.
func (h *history) verifyRequiredClean() (fileFacts, [32]byte, error) {
	f, st, _, e := h.openRequiredRecords(false)
	if e != nil {
		return st, [32]byte{}, e
	}
	var raw [requiredRecordBytes]byte
	if h.readRequiredRecords(f, st, &raw) != nil {
		return st, [32]byte{}, h.requiredFailure()
	}
	_, ok := requiredCleanData(&raw, h.stateRecord)
	if !ok || h.initialState {
		return st, [32]byte{}, h.requiredFailure()
	}
	if f.close() != nil {
		return st, [32]byte{}, h.requiredFailure()
	}
	return st, sha256.Sum256(raw[:]), nil
}
