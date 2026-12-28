// SPDX-License-Identifier: Apache-2.0
// Filename: internal/config/fsync_on_commit_test.go

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// local_storage.fsync_on_commit is opt-in: absent means off, as sudo_logsrvd
// behaves.
func TestFsyncOnCommitSetting(t *testing.T) {
	for name, tc := range map[string]struct {
		line string
		want bool
	}{
		"absent": {"", false},
		"false":  {"  fsync_on_commit: false\n", false},
		"true":   {"  fsync_on_commit: true\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			content := "server:\n  mode: local\n  listen_address: \"127.0.0.1:30343\"\n" +
				"local_storage:\n  log_directory: /var/log/gosudo-io\n" + tc.line
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.LocalStorage.FsyncOnCommit; got != tc.want {
				t.Errorf("FsyncOnCommit = %v, want %v", got, tc.want)
			}
		})
	}
}
