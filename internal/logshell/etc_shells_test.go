// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/etc_shells_test.go
package logshell

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// Registering a shell adds a line of its own, however the list ends: joined to
// the last line it would unregister that shell and register neither.
func TestInstallKeepsEveryShellOnItsOwnLine(t *testing.T) {
	for name, list := range map[string]string{
		"terminated":                "/bin/sh\n/bin/bash\n",
		"last line unterminated":    "/bin/sh\n/bin/bash",
		"a comment unterminated":    "/bin/sh\n/bin/bash\n# local additions",
		"one of ours unterminated":  "/bin/sh\n/bin/bash\n/usr/sbin/lbash",
		"a blank line at the end":   "/bin/sh\n/bin/bash\n\n",
		"empty":                     "",
		"a single unterminated one": "/bin/bash",
	} {
		t.Run(name, func(t *testing.T) {
			fr := newFakeRoot(t)
			if err := os.WriteFile(fr.shells, []byte(list), 0o644); err != nil {
				t.Fatal(err)
			}
			// Twice: an upgrade runs install again.
			for range 2 {
				if out, err := fr.run(t, "install"); err != nil {
					t.Fatalf("install: %v\n%s", err, out)
				}
			}
			got := strings.Split(strings.TrimSuffix(fr.read(t, "etc/shells"), "\n"), "\n")
			var want []string
			if list != "" {
				want = strings.Split(strings.TrimSuffix(list, "\n"), "\n")
			}
			for _, shell := range []string{"/usr/sbin/lsh", "/usr/sbin/lbash", "/usr/sbin/lzsh"} {
				if !slices.Contains(want, shell) {
					want = append(want, shell)
				}
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("/etc/shells holds %q, want the lines %q", got, want)
			}
		})
	}
}
