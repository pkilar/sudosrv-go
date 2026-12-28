// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/journalname.go
package logshell

// What happens to the names in a spool. Every account that is recorded can
// create files there, and most spools let it see the names that are taken. So a
// name that is taken is never a reason to give up: a journal moves to the name
// its state calls for where that is free, and otherwise to one of the same shape
// that nobody can foresee. And every name may be the only copy of a session, so
// none is ever written over.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// renameNoReplace gives the file at from the name to. Where to names another
// file it changes nothing and returns an error matching fs.ErrExist.
func renameNoReplace(from, to string) error {
	err := renameExclusive(from, to)
	// A crash between the two steps of linkNoReplace leaves both names on one
	// file, and then removing the old one completes the rename.
	if errors.Is(err, fs.ErrExist) && from != to && sameFile(from, to) {
		return os.Remove(from)
	}
	return err
}

// linkNoReplace is renameNoReplace for a system or filesystem that cannot
// rename without replacing: link(2) refuses a name that is taken.
func linkNoReplace(from, to string) error {
	err := os.Link(from, to)
	switch {
	case err == nil:
		if err := os.Remove(from); err != nil {
			return errors.Join(err, os.Remove(to))
		}
		return nil
	case errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EPERM):
		// A filesystem without hard links.
		if _, statErr := os.Lstat(to); errors.Is(statErr, fs.ErrNotExist) {
			return os.Rename(from, to)
		}
	}
	return err
}

func sameFile(a, b string) bool {
	first, errFirst := os.Lstat(a)
	second, errSecond := os.Lstat(b)
	return errFirst == nil && errSecond == nil && os.SameFile(first, second)
}

// freeNameTries bounds the search for a free name. One unforeseeable name is
// enough; the rest are for a filesystem that answers "exists" wrongly.
const freeNameTries = 4

// renameFree renames the journal at from to want or, where something else has
// that name, to a form of it that nobody can foresee. It returns the name the
// journal now has, which is from if it could not be moved.
func renameFree(from, want string) (string, error) {
	to := want
	var err error
	for range freeNameTries {
		if err = renameNoReplace(from, to); err == nil {
			return to, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			break
		}
		to = unforeseenName(want)
	}
	return from, fmt.Errorf("rename %s: %w", from, err)
}

// nonceBytes is the randomness in a name that stands in for a taken one.
const nonceBytes = 16

// unforeseenName puts fresh randomness behind the session's id in the name of a
// journal, in place of any that is there, so that the result begins and ends as
// the name did and does not grow with each move.
func unforeseenName(want string) string {
	dir, base := filepath.Split(want)
	id, rest, _ := strings.Cut(base, ".")
	if old, after, ok := strings.Cut(rest, "."); ok && len(old) == 2*nonceBytes {
		if _, err := hex.DecodeString(old); err == nil {
			rest = after
		}
	}
	var nonce [nonceBytes]byte
	_, _ = rand.Read(nonce[:]) // documented never to fail
	return dir + id + "." + hex.EncodeToString(nonce[:]) + "." + rest
}

// nameState is what the name of a journal says has happened to it.
type nameState int

const (
	stateOther    nameState = iota
	stateNew                // being created: nothing is in it yet
	stateRecorded           // *.journal: being recorded, or left by a recorder that ended
	stateUndelivered
	stateFlushing // claimed by a delivery
	stateIncomplete
	stateParked // corrupt, rejected, indeterminate or delivered
)

func stateOf(name string) nameState {
	for suffix, state := range map[string]nameState{
		journalNew:           stateNew,
		JournalSuffix:        stateRecorded,
		journalUndelivered:   stateUndelivered,
		journalFlushing:      stateFlushing,
		journalIncomplete:    stateIncomplete,
		journalCorrupt:       stateParked,
		journalRejected:      stateParked,
		journalIndeterminate: stateParked,
		journalDelivered:     stateParked,
	} {
		if strings.HasSuffix(name, suffix) {
			return state
		}
	}
	return stateOther
}

// renamedFrom lists, for the state a journal is moved to, the states it is moved
// from. Where a move that was cut off leaves both names, the one kept is the one
// that cannot lead to a session being sent twice or with a gap: the new name,
// except for a claim, which is cut off before anything is sent.
var renamedFrom = map[nameState][]nameState{
	stateRecorded:    {stateNew, stateFlushing},
	stateUndelivered: {stateRecorded, stateFlushing},
	stateIncomplete:  {stateRecorded, stateFlushing},
	stateParked:      {stateFlushing},
}

// cutOffRename says which of two names of one file to keep, if a move of a
// journal that was cut off could have left them.
func cutOffRename(a, b string) (keep, drop string, ok bool) {
	idA, _, _ := strings.Cut(a, ".")
	idB, _, _ := strings.Cut(b, ".")
	if idA != idB {
		return "", "", false
	}
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		if slices.Contains(renamedFrom[stateOf(pair[0])], stateOf(pair[1])) {
			return pair[0], pair[1], true
		}
	}
	return "", "", false
}

// finishRenames removes the second name of every journal in dir that a move left
// with two, and reports whether it removed any. Delivery refuses a file with two
// names, so such a journal would otherwise wait for a person for ever.
func finishRenames(dir string, entries []fs.DirEntry, report func(string)) (removed bool) {
	type fileID struct{ dev, ino uint64 }
	names := map[fileID][]string{}
	var order []fileID
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), JournalPrefix) || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue // gone, or delivery will say what is wrong with it
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Nlink != 2 {
			continue
		}
		id := fileID{uint64(st.Dev), uint64(st.Ino)} // #nosec G115 -- only compared
		if names[id] == nil {
			order = append(order, id)
		}
		names[id] = append(names[id], entry.Name())
	}
	for _, id := range order {
		two := names[id]
		if len(two) != 2 {
			continue // the other name is not a journal's
		}
		keep, drop, ok := cutOffRename(two[0], two[1])
		if !ok {
			continue
		}
		switch err := dropName(filepath.Join(dir, keep), filepath.Join(dir, drop)); {
		case err == nil:
			removed = true
			report(fmt.Sprintf("finished a rename that was cut off: %s is now only %s", drop, keep))
		case errors.Is(err, ErrJournalInUse), errors.Is(err, fs.ErrNotExist):
		default:
			report(fmt.Sprintf("cannot finish the rename of %s to %s: %v", drop, keep, err))
		}
	}
	return removed
}

// dropName removes drop, another name of the journal at keep, unless somebody is
// at work on the journal.
func dropName(keep, drop string) error {
	held, err := holdJournal(keep)
	if err != nil {
		return err
	}
	defer func() { _ = held.Close() }()
	if !sameFile(keep, drop) {
		return fs.ErrNotExist
	}
	return os.Remove(drop)
}
