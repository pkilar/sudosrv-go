// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"fmt"
	"testing"

	"sudosrv/internal/config"
	"sudosrv/internal/relay"
)

// -validate and -dry-run fail where startup would: on a relay cache directory
// whose filesystem cannot rename without replacing.
func TestValidateChecksTheCacheDirectoryRename(t *testing.T) {
	original := probeCacheRename
	t.Cleanup(func() { probeCacheRename = original })
	dir := t.TempDir()
	cfg := &config.Config{
		Server: config.ServerConfig{Mode: "relay"},
		Relay:  config.RelayConfig{RelayCacheDirectory: dir},
	}
	if err := checkStartupInputs(cfg); err != nil {
		t.Fatalf("checkStartupInputs: %v", err)
	}
	probed := ""
	probeCacheRename = func(path string) error {
		probed = path
		return fmt.Errorf("%s: %w", path, relay.ErrNoReplaceRename)
	}
	if err := checkStartupInputs(cfg); !errors.Is(err, relay.ErrNoReplaceRename) {
		t.Errorf("checkStartupInputs = %v, want ErrNoReplaceRename", err)
	}
	if probed != dir {
		t.Errorf("probed %q, want %q", probed, dir)
	}
}
