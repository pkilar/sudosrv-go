// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/rename_unix.go

//go:build unix && !linux

package logshell

import (
	"os"
	"time"
)

func renameExclusive(from, to string) error { return linkNoReplace(from, to) }

// lastChanged is the best these systems offer without a file of each's own: the
// time of the last write, which a journal's owner can set.
func lastChanged(info os.FileInfo) time.Time { return info.ModTime() }
