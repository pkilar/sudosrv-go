// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/filesize.go
package logshell

import (
	"fmt"
	"log/slog"
	"math"
	"os/exec"
	"sync"
	"syscall"
)

// The limit on file size is one the recorded user can set: whoever enters logsh
// through su, or from a shell of their own, chooses the soft limit it starts
// with, and a journal that may not grow is a session that is not recorded. So
// logsh raises its own soft limit to the hard one for as long as it records.
// The shell is still started with the limits logsh was given.

const (
	// minJournalLimit is the smallest file size limit under which a journal is
	// opened at all.
	minJournalLimit = 4096
	// closingRoom is what the records that close a journal may need: the marker
	// of a gap and the record of how the session ended.
	closingRoom = 1024
)

var fileSize struct {
	sync.Mutex
	holders   int
	raised    bool
	inherited syscall.Rlimit
}

// holdFileSizeLimit raises the soft limit on file size until the returned
// function is called.
func holdFileSizeLimit() (release func()) {
	fileSize.Lock()
	defer fileSize.Unlock()
	if fileSize.holders == 0 {
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			slog.Warn("logsh cannot read the file size limit", "error", err)
		} else if limit.Cur != limit.Max {
			fileSize.inherited = limit
			fileSize.raised = setFileSizeLimit(syscall.Rlimit{Cur: limit.Max, Max: limit.Max})
		}
	}
	fileSize.holders++
	return func() {
		fileSize.Lock()
		defer fileSize.Unlock()
		fileSize.holders--
		if fileSize.holders == 0 && fileSize.raised {
			setFileSizeLimit(fileSize.inherited)
			fileSize.raised = false
		}
	}
}

func setFileSizeLimit(limit syscall.Rlimit) bool {
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		slog.Warn("logsh cannot set its file size limit", "error", err)
		return false
	}
	return true
}

// startWithInheritedLimit is cmd.Start with the file size limit logsh was
// started with, so that recording a session does not change it for the shell.
// A child takes its limits at the fork, which is why they are lowered around it
// rather than set on the child once it is running.
func startWithInheritedLimit(cmd *exec.Cmd) error {
	fileSize.Lock()
	defer fileSize.Unlock()
	if fileSize.raised && setFileSizeLimit(fileSize.inherited) {
		defer setFileSizeLimit(syscall.Rlimit{Cur: fileSize.inherited.Max, Max: fileSize.inherited.Max})
	}
	return cmd.Start()
}

// checkFileSizeLimit refuses a journal that could not hold need bytes.
func checkFileSizeLimit(need uint64) error {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		return fmt.Errorf("read the file size limit: %w", err)
	}
	// The conversion is for systems where the fields are signed, and where the
	// largest value still means no limit.
	if current := uint64(limit.Cur); current < need && current < math.MaxInt64 { //nolint:unconvert
		return fmt.Errorf("file size limit of %d bytes is too small to hold a session record", current)
	}
	return nil
}
