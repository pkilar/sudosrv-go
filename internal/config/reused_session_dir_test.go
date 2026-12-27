// SPDX-License-Identifier: Apache-2.0
// Filename: internal/config/reused_session_dir_test.go

package config

import (
	"fmt"
	"strings"
	"testing"
)

const reuseWarning = "each later session replaces the files of the earlier ones"

// Not parallel: captureLog replaces the default logger.
func TestSharedSessionDirectoriesAreWarnedAboutOnce(t *testing.T) {
	for _, tc := range []struct {
		name, storage string
		want          int
	}{
		{"defaults", "", 0},
		{"seq", "iolog_dir: /var/log/io\n  iolog_file: '%{seq}'", 0},
		{"rand", "iolog_dir: /var/log/io\n  iolog_file: '%{user}-%{rand}'", 0},
		{"XXXXXX", "iolog_dir: /var/log/io\n  iolog_file: '%{command}.XXXXXX'", 0},
		{"number in the directory", "iolog_dir: '/var/log/io/%{seq}'\n  iolog_file: log", 0},
		{"UUID layout", "iolog_dir: ''\n  iolog_file: '%{user}'", 0},
		{"nothing unique", "iolog_dir: '/var/log/io/%{hostname}'\n  iolog_file: '%{user}'", 1},
		{"time only", "iolog_dir: /var/log/io\n  iolog_file: '%{epoch}-%{command}'", 1},
		{"escaped seq", "iolog_dir: /var/log/io\n  iolog_file: '%%{seq}'", 1},
		{"XXXXXX not last", "iolog_dir: /var/log/io\n  iolog_file: 'XXXXXX.log'", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := "server:\n  mode: local\n"
			if tc.storage != "" {
				text += fmt.Sprintf("local_storage:\n  %s\n", tc.storage)
			}
			logged := captureLog(t)
			if err := validateText(t, text); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if got := strings.Count(logged.String(), reuseWarning); got != tc.want {
				t.Errorf("warned %d times, want %d:\n%s", got, tc.want, logged)
			}
		})
	}
}

// A relay files nothing, so its templates say nothing about it.
func TestRelayModeSaysNothingAboutSessionDirectories(t *testing.T) {
	logged := captureLog(t)
	if err := validateText(t, relayBase+"local_storage:\n  iolog_dir: /var/log/io\n  iolog_file: fixed\n"); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if strings.Contains(logged.String(), reuseWarning) {
		t.Errorf("unexpected warning:\n%s", logged)
	}
}
