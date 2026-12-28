// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

// A level that a reload would refuse is refused by Validate, which startup and
// -validate run too.
func TestValidateOperationalLogLevel(t *testing.T) {
	cases := map[string]bool{ // level -> accepted
		"": true, "debug": true, "info": true, "warn": true, "warning": true, "error": true,
		" WARN ": true,
		"chatty": false, "trace": false, "off": false, "info,debug": false, " ": false,
	}
	for level, accepted := range cases {
		cfg := &Config{
			Server: ServerConfig{Mode: "local", ListenAddress: "127.0.0.1:30343", ServerOperationalLogLevel: level},
			LocalStorage: LocalStorageConfig{
				LogDirectory: "/var/log/sudo-io",
				IologMode:    0o600,
			},
		}

		err := Validate(cfg)

		switch {
		case accepted && err != nil:
			t.Errorf("level %q refused: %v", level, err)
		case !accepted && err == nil:
			t.Errorf("level %q accepted", level)
		case !accepted && !strings.Contains(err.Error(), "server.server_operational_log_level"):
			t.Errorf("level %q: error %q does not name the setting", level, err)
		}
	}
}
