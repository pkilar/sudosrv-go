// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// loadConfigText runs a config file's text through LoadConfig.
func loadConfigText(t *testing.T, text string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return LoadConfig(path)
}

// captureLog redirects the default logger for the rest of the test. A test that
// uses it must not be parallel.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logged
}

const notAMode = "is not a permission mode"

func TestIologModeIsReadAsOctalHoweverItIsSpelled(t *testing.T) {
	t.Parallel()
	tests := []struct {
		spelling          string
		file, dir         uint32
		loadErr, checkErr string
	}{
		{spelling: "400", file: 0o600, dir: 0o700},
		{spelling: "440", file: 0o640, dir: 0o750},
		{spelling: "0440", file: 0o640, dir: 0o750},
		{spelling: "0o440", file: 0o640, dir: 0o750},
		{spelling: `"440"`, file: 0o640, dir: 0o750},
		{spelling: "!!int 440", file: 0o640, dir: 0o750},
		{spelling: "!!str 440", file: 0o640, dir: 0o750},
		{spelling: "600", file: 0o600, dir: 0o700},
		{spelling: "640", file: 0o640, dir: 0o750},
		{spelling: "0640", file: 0o640, dir: 0o750},
		{spelling: "'0640'", file: 0o640, dir: 0o750},
		{spelling: "00640", file: 0o640, dir: 0o750},
		{spelling: "500", file: 0o600, dir: 0o700},
		{spelling: "0", file: 0o600, dir: 0o700},
		// Absent values keep the default.
		{spelling: "", file: 0o600, dir: 0o700},
		{spelling: "~", file: 0o600, dir: 0o700},
		{spelling: "null", file: 0o600, dir: 0o700},

		{spelling: "620", file: 0o620, dir: 0o730, checkErr: "file mode 0620 is group-writable"},
		{spelling: "660", file: 0o660, dir: 0o770, checkErr: "file mode 0660 is group-writable"},
		{spelling: "644", file: 0o644, dir: 0o755, checkErr: "is world-readable"},
		{spelling: "602", file: 0o602, dir: 0o703, checkErr: "is world-writable"},
		{spelling: "777", file: 0o666, dir: 0o777, checkErr: "is world-writable"},

		{spelling: "1000", loadErr: notAMode},
		{spelling: "888", loadErr: notAMode},
		{spelling: "649", loadErr: notAMode},
		{spelling: "-1", loadErr: notAMode},
		{spelling: "+440", loadErr: notAMode},
		{spelling: "rw", loadErr: notAMode},
		{spelling: "0x120", loadErr: notAMode},
		{spelling: "0b100100000", loadErr: notAMode},
		{spelling: "4_40", loadErr: notAMode},
		{spelling: "440.0", loadErr: notAMode},
		{spelling: "0o", loadErr: notAMode},
		{spelling: `""`, loadErr: notAMode},
		{spelling: `" 440"`, loadErr: notAMode},
		{spelling: "|\n    440", loadErr: notAMode},
		{spelling: "99999999999999999999", loadErr: notAMode},
		{spelling: "[440]", loadErr: "cannot unmarshal !!seq"},
		{spelling: "{a: 440}", loadErr: "cannot unmarshal !!map"},
	}
	for _, tt := range tests {
		t.Run(tt.spelling, func(t *testing.T) {
			t.Parallel()
			cfg, err := loadConfigText(t, "local_storage:\n  iolog_mode: "+tt.spelling+"\n")
			if tt.loadErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.loadErr) {
					t.Fatalf("LoadConfig() = %v, want an error containing %q", err, tt.loadErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			file, dir := cfg.LocalStorage.EffectiveFileMode(), cfg.LocalStorage.EffectiveDirMode()
			if file != tt.file || dir != tt.dir {
				t.Errorf("effective modes = file %04o dir %04o, want file %04o dir %04o", file, dir, tt.file, tt.dir)
			}
			err = Validate(cfg)
			switch {
			case tt.checkErr == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tt.checkErr != "" && (err == nil || !strings.Contains(err.Error(), tt.checkErr)):
				t.Errorf("Validate() = %v, want an error containing %q", err, tt.checkErr)
			}
		})
	}
}

// The deprecated overrides are taken as they are, so they are read the same way
// and held to the same rules as the derived modes.
func TestModeOverridesAreReadAsOctalAndChecked(t *testing.T) {
	t.Parallel()
	tests := []struct {
		line              string
		file, dir         uint32
		loadErr, checkErr string
	}{
		{line: "file_permissions: 400", file: 0o400, dir: 0o700},
		{line: "file_permissions: 440", file: 0o440, dir: 0o700},
		{line: "file_permissions: 0o640", file: 0o640, dir: 0o700},
		{line: `file_permissions: "0640"`, file: 0o640, dir: 0o700},
		{line: "dir_permissions: 500", file: 0o600, dir: 0o500},
		{line: "dir_permissions: 750", file: 0o600, dir: 0o750},
		{line: "file_permissions: 0", file: 0o600, dir: 0o700},
		{line: "file_permissions: 660", file: 0o660, dir: 0o700, checkErr: "file mode 0660 is group-writable"},
		{line: "dir_permissions: 770", file: 0o600, dir: 0o770, checkErr: "directory mode 0770 is group-writable"},
		{line: "dir_permissions: 720", file: 0o600, dir: 0o720, checkErr: "directory mode 0720 is group-writable"},
		{line: "dir_permissions: 600", file: 0o600, dir: 0o600, checkErr: "lacks owner-exec"},
		{line: "dir_permissions: 1750", loadErr: "local_storage.dir_permissions: " + `"1750" ` + notAMode},
		{line: "file_permissions: 888", loadErr: "local_storage.file_permissions: " + `"888" ` + notAMode},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			t.Parallel()
			cfg, err := loadConfigText(t, "local_storage:\n  "+tt.line+"\n")
			if tt.loadErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.loadErr) {
					t.Fatalf("LoadConfig() = %v, want an error containing %q", err, tt.loadErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			file, dir := cfg.LocalStorage.EffectiveFileMode(), cfg.LocalStorage.EffectiveDirMode()
			if file != tt.file || dir != tt.dir {
				t.Errorf("effective modes = file %04o dir %04o, want file %04o dir %04o", file, dir, tt.file, tt.dir)
			}
			err = Validate(cfg)
			switch {
			case tt.checkErr == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tt.checkErr != "" && (err == nil || !strings.Contains(err.Error(), tt.checkErr)):
				t.Errorf("Validate() = %v, want an error containing %q", err, tt.checkErr)
			}
		})
	}
}

// The text that reaches a mode key by way of an anchor or a merge is read the
// same way as text written on the key itself.
func TestModesReachedIndirectlyAreReadAsOctal(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"alias":     "server:\n  server_id: &mode 440\nlocal_storage:\n  iolog_mode: *mode\n",
		"merge key": "local_storage:\n  <<: {iolog_mode: 440}\n",
		"flow":      "local_storage: {iolog_mode: 440}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg, err := loadConfigText(t, text)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if got := cfg.LocalStorage.IologMode; got != 0o440 {
				t.Errorf("IologMode = %04o, want 0440", got)
			}
		})
	}
}

// Relay mode creates the event logfile with these modes, so they are checked
// there too whenever that destination is in use.
func TestRelayModeChecksModesUsedByTheEventLogfile(t *testing.T) {
	t.Parallel()
	const relay = "server:\n  mode: relay\nrelay:\n  upstream_host: logs.example.net:30343\n" +
		"local_storage:\n  iolog_mode: 0666\n"
	cfg, err := loadConfigText(t, relay+"eventlog:\n  log_type: logfile\n")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Errorf("Validate() with an event logfile = %v, want the world-writable refusal", err)
	}
	cfg.EventLog.LogType = "syslog"
	if err := Validate(cfg); err != nil {
		t.Errorf("Validate() with no file written under these modes = %v, want nil", err)
	}
}

// Not parallel: it captures the default logger.
func TestModesWithoutOwnerWriteWarn(t *testing.T) {
	logged := captureLog(t)
	const warning = "lack owner write"
	for _, tt := range []struct {
		line string
		want bool
	}{
		{"file_permissions: 400", true},
		{"dir_permissions: 500", true},
		// iolog_mode always derives owner read and write.
		{"iolog_mode: 400", false},
	} {
		cfg, err := loadConfigText(t, "local_storage:\n  "+tt.line+"\n")
		if err != nil {
			t.Fatalf("%s: LoadConfig: %v", tt.line, err)
		}
		logged.Reset()
		if err := Validate(cfg); err != nil {
			t.Fatalf("%s: Validate: %v", tt.line, err)
		}
		if got := strings.Contains(logged.String(), warning); got != tt.want {
			t.Errorf("%s: warned = %v, want %v; logged: %q", tt.line, got, tt.want, logged.String())
		}
	}
}
