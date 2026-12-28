// SPDX-License-Identifier: Apache-2.0

//go:build unix

// With fsync_on_commit, a session closed without its ExitMessage is on disk
// whole, so that it can be acknowledged. These tests replace syncHandle, so
// none of them runs in parallel.

package storage

import (
	"errors"
	"testing"
)

func TestFsyncOnCommitSyncsNewStreamFilesOnClose(t *testing.T) {
	for name, compress := range map[string]bool{"plain": false, "compressed": true} {
		t.Run(name, func(t *testing.T) {
			log := watchSyncs(t)
			cfg := fsyncConfig(t)
			cfg.Compress = compress
			s := startSession(t, cfg, createTestAcceptMessage())
			dir := s.sessionDir

			mustCommit(t, s, ttyoutMsg("first"))
			// Too soon for a commit point, and it creates ttyin.
			send(t, s, ttyinMsg("typed"))

			if err := s.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			log.assertDurable(t, cfg.LogDirectory, dir)
		})
	}
}

func TestCloseReportsAFailureToSyncTheSessionDirectory(t *testing.T) {
	log := watchSyncs(t)
	cfg := fsyncConfig(t)
	s := startSession(t, cfg, createTestAcceptMessage())
	mustCommit(t, s, ttyoutMsg("first"))
	send(t, s, ttyinMsg("typed"))

	log.fail = failSyncOf(s.sessionDir)
	if err := s.Close(); !errors.Is(err, errSync) {
		t.Errorf("Close = %v, want the sync failure", err)
	}
}
