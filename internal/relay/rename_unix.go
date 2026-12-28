// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/rename_unix.go

//go:build unix && !linux

package relay

func renameExclusive(oldPath, newPath string) error {
	return linkNoReplace(oldPath, newPath)
}
