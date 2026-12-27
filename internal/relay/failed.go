// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/failed.go
package relay

import (
	"errors"
	"log/slog"
	"path/filepath"
	"sync"
)

// A journal on which a write or sync has failed cannot be trusted again: the
// kernel reports a failed fsync once and may already have dropped the pages, so
// a later fsync of the same file succeeds without covering them. The latch in
// journal dies with the session, so the failure is also recorded against the
// file, both on disk and in this process.

// errJournalFailed refuses the restart of a journal that has failed.
var errJournalFailed = errors.New("relay journal had a failed write or sync and cannot be resumed")

// failedJournals holds the key of every journal that has failed in this
// process. It is what refuses a restart when the journal could not be renamed,
// and it is never pruned.
var failedJournals sync.Map

func journalHasFailed(path string) bool {
	_, failed := failedJournals.Load(journalKey(path))
	return failed
}

// markJournalFailed records that the journal at path has failed. The caller
// owns the journal. An unfinished session's journal is parked under
// FailedSuffix, which also refuses a restart after the daemon is restarted and
// keeps orphan recovery from delivering it. A complete one keeps its name: it
// cannot be resumed anyway, and it is still to be forwarded.
func markJournalFailed(path string, complete bool, cause error) {
	if _, marked := failedJournals.LoadOrStore(journalKey(path), struct{}{}); marked {
		return
	}
	if complete {
		slog.Error("Relay journal failed after the session completed; it will still be forwarded",
			"file", path, "error", cause)
		return
	}
	deadLetter(path, FailedSuffix, cause.Error())
	if err := syncDir(filepath.Dir(path)); err != nil {
		slog.Error("Could not make the parking of a failed relay journal durable", "file", path, "error", err)
	}
}
