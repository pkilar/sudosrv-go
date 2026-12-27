// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"sudosrv/internal/config"
	"testing"
)

// Pins the relay cache directory at 0700, including one an older release left
// wider. The cache holds unfiltered keystrokes, so group or other access hands
// local users other people's passwords.
func TestInitializeRelayModeTightensCacheDirectory(t *testing.T) {
	for _, tt := range []struct {
		name     string
		existing os.FileMode // 0 means the directory is not there yet
	}{
		{"NewDirectory", 0},
		{"ExistingGroupReadable", 0750},
		{"ExistingWorldWritable", 0777},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "cache")
			if tt.existing != 0 {
				if err := os.Mkdir(dir, tt.existing); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				// Mkdir is subject to the umask; Chmod is not.
				if err := os.Chmod(dir, tt.existing); err != nil {
					t.Fatalf("chmod: %v", err)
				}
			}
			err := initializeRelayMode(&config.Config{
				Server: config.ServerConfig{Mode: "relay"},
				Relay:  config.RelayConfig{RelayCacheDirectory: dir},
			})
			if err != nil {
				t.Fatalf("initializeRelayMode: %v", err)
			}
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatalf("stat: %v", err)
			}
			if got := info.Mode().Perm(); got != 0700 {
				t.Errorf("cache directory mode = %04o, want 0700", got)
			}
		})
	}
}
