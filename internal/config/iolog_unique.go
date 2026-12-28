// SPDX-License-Identifier: Apache-2.0
// Filename: internal/config/iolog_unique.go

package config

import (
	"path/filepath"
	"strings"
)

// mkdtempSuffix ends a path that is created mkdtemp style, with the Xs replaced
// (lib/iolog/iolog_mkpath.c).
const mkdtempSuffix = "XXXXXX"

// UsesIologEscape reports whether an iolog_dir or iolog_file template expands
// the %{name} escape. "%%" is a literal percent sign, so "%%{name}" does not.
func UsesIologEscape(template, name string) bool {
	escape := "%{" + name + "}"
	for i := 0; i < len(template); i++ {
		switch {
		case strings.HasPrefix(template[i:], "%%"):
			i++
		case strings.HasPrefix(template[i:], escape):
			return true
		}
	}
	return false
}

// UniqueSessionDirs reports whether the configuration asks for a directory of
// its own for every session: the templates are unused, or hold %{seq} or
// %{rand}, or end in XXXXXX.
func (c *LocalStorageConfig) UniqueSessionDirs() bool {
	if c.IologDir == "" || c.IologFile == "" {
		return true // the UUID layout
	}
	for _, template := range []string{c.IologDir, c.IologFile} {
		if UsesIologEscape(template, "seq") || UsesIologEscape(template, "rand") {
			return true
		}
	}
	return strings.HasSuffix(filepath.Base(filepath.Join(c.IologDir, c.IologFile)), mkdtempSuffix)
}
