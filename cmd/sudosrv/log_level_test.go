// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

// -log-level overrides the configured level but does not excuse it: a reload
// reads the configured one, so starting with an unknown one would leave every
// later reload rejected.
func TestUnknownConfiguredLogLevelFailsWithOverride(t *testing.T) {
	// The address is taken, so that a startup that wrongly gets past the check
	// fails to listen instead of serving until the test times out.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	writeTestFile(t, path, []byte(fmt.Sprintf("server:\n  listen_address: %q\n"+
		"  server_operational_log_level: chatty\nlocal_storage:\n  log_directory: %q\n"+
		"eventlog:\n  log_type: none\n", busy.Addr(), dir)))
	modes := map[string]struct{ validate, dryRun bool }{
		"startup":  {},
		"validate": {validate: true},
		"dry run":  {dryRun: true},
	}
	for name, mode := range modes {
		for _, override := range []string{"", "debug"} {
			err := runApplication(&CommandLineFlags{
				ConfigFile: &path, LogLevel: &override, Validate: &mode.validate, DryRun: &mode.dryRun,
			})

			var cfgErr *configError
			if !errors.As(err, &cfgErr) || !strings.Contains(err.Error(), "server.server_operational_log_level") {
				t.Errorf("%s with -log-level=%q: error = %v, want a configuration error naming the setting", name, override, err)
			}
		}
	}
}
