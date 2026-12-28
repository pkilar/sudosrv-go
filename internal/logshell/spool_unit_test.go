// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/spool_unit_test.go
package logshell

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSpoolConfiguredSkipsOnlyAnUnmistakablyEmptySpool covers the delivery
// unit's ExecCondition. A wrong "skip" leaves recordings on the host with
// nothing to show it, so only a configuration that names no directory beyond
// doubt may skip; anything else runs and lets logsh report.
func TestSpoolConfiguredSkipsOnlyAnUnmistakablyEmptySpool(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		wantRun bool
	}{
		{"no key", "record_users: [root]\n", false},
		{"commented out", "server:\n  # journal_directory: /var/spool/logsh\n", false},
		{"empty double quotes", "server:\n  journal_directory: \"\"\n", false},
		{"empty single quotes", "server:\n  journal_directory: ''\n", false},
		{"tilde with a comment", "server:\n  journal_directory: ~   # none\n", false},
		{"null with CRLF", "server:\r\n  journal_directory: null\r\n", false},
		{"plain path", "server:\n  journal_directory: /var/spool/logsh\n", true},
		{"quoted path", "server:\n  journal_directory: \"/srv/spool\"\n", true},
		{"value on the next line", "server:\n  journal_directory:\n    /srv/spool\n", true},
		{"tab before the value", "server:\n  journal_directory:\t/srv/spool\n", true},
		{"flow mapping", "server: {journal_directory: /srv/spool}\n", true},
		{"JSON style", `{"server": {"journal_directory": "/srv/spool"}}` + "\n", true},
		{"quoted key", "server:\n  \"journal_directory\": /srv/spool\n", true},
		{"path that begins like null", "server:\n  journal_directory: null/x\n", true},
	}
	script, err := filepath.Abs(installScript)
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, confDir string) bool {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), script, "spool-configured")
		cmd.Env = append(os.Environ(), "ROOT=", "CONFDIR="+confDir)
		out, err := cmd.CombinedOutput()
		if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == 1 {
			return false
		}
		if err != nil {
			t.Fatalf("spool-configured: %v\n%s", err, out)
		}
		return true
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "logsh.yaml"), []byte(tt.config), 0o644); err != nil {
				t.Fatal(err)
			}
			if got := run(t, dir); got != tt.wantRun {
				t.Errorf("delivery runs = %v for %q, want %v", got, tt.config, tt.wantRun)
			}
		})
	}
	t.Run("shipped example", func(t *testing.T) {
		dir := t.TempDir()
		body := readPackaging(t, "../../examples/logsh.yaml")
		if err := os.WriteFile(filepath.Join(dir, "logsh.yaml"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if run(t, dir) {
			t.Error("the default configuration has no spool, yet delivery would run and fail")
		}
	})
	t.Run("unreadable configuration is left to logsh", func(t *testing.T) {
		if !run(t, filepath.Join(t.TempDir(), "absent")) {
			t.Error("a missing configuration skipped delivery without a word")
		}
	})
}

// TestNoMaintainerScriptStopsADelivery: a delivery cut off part way leaves a
// journal that a person has to reconcile with the server, so packaging acts on
// the timer and never on the service.
func TestNoMaintainerScriptStopsADelivery(t *testing.T) {
	for _, path := range []string{debPostinst, debPrerm, archInstall, rpmSpec, "../../packaging/debian/rules"} {
		code := executable(readPackaging(t, path))
		for line := range strings.SplitSeq(code, "\n") {
			if strings.Contains(line, "logsh-deliver.service") &&
				(strings.Contains(line, "systemctl") || strings.Contains(line, "%systemd") ||
					strings.Contains(line, "dh_installsystemd")) {
				t.Errorf("%s acts on the delivery service: %q", path, line)
			}
		}
	}
}
