// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// The error of an exit that reached the journal says so, so that the alert does
// not report as lost what will be forwarded.
func TestExitErrorTellsAStoredRecordFromALostOne(t *testing.T) {
	cases := map[string]struct {
		faults *faultyFile
		want   error // nil: the exit is not in the journal
	}{
		"close fails after the sync": {&faultyFile{closeErr: syscall.EIO}, ErrNotSealed},
		"sync fails":                 {&faultyFile{syncErr: syscall.EIO}, ErrNotDurable},
		"sync and close fail":        {&faultyFile{syncErr: syscall.EIO, closeErr: syscall.EIO}, ErrNotDurable},
		"write fails":                {&faultyFile{writeErr: syscall.ENOSPC}, nil},
		"write fails half way":       {&faultyFile{writeErr: syscall.ENOSPC, short: true}, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := newJournalSession(t)
			injectFaults(s, tc.faults)

			resp, err := s.HandleClientMessage(exitMsg())
			if err == nil || resp != nil {
				t.Fatalf("exit = %v, %v, want an error and no commit point", resp, err)
			}
			for _, sentinel := range []error{ErrNotSealed, ErrNotDurable} {
				is := errors.Is(tc.want, sentinel)
				if errors.Is(err, sentinel) != is {
					t.Errorf("errors.Is(%q, %q) = %v, want %v", err, sentinel, !is, is)
				}
				// The alert's wording goes by the start of the text.
				if strings.HasPrefix(err.Error(), sentinel.Error()) != is {
					t.Errorf("error %q starting with %q is %v, want %v", err, sentinel, !is, is)
				}
			}
			path := s.cacheFileName
			if tc.faults.writeErr != nil {
				path += FailedSuffix // an unfinished journal is parked
			}
			stored := false
			for _, msg := range wholeRecords(t, path) {
				stored = stored || isExitMessage(msg)
			}
			if stored != (tc.want != nil) {
				t.Errorf("exit in the journal = %v, want %v", stored, tc.want != nil)
			}
		})
	}
}
