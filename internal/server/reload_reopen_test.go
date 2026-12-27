// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/eventlog"
)

// rejectedReloads are ways for a configuration file to be refused, one for each
// stage of a reload. Each takes the running file and returns the one to reload.
func rejectedReloads(t *testing.T) map[string]func(running string) string {
	t.Helper()
	busy := occupiedAddress(t)
	absent := filepath.Join(t.TempDir(), "absent")
	withServer := func(running, setting string) string {
		return strings.Replace(running, "server:\n", "server:\n"+setting, 1)
	}
	return map[string]func(string) string{
		"syntax error": func(string) string { return "server: [\n" },
		"unknown log level": func(running string) string {
			return withServer(running, "  server_operational_log_level: chatty\n")
		},
		"change needing a restart": func(running string) string {
			return withServer(running, "  max_connections: 7\n")
		},
		"unreadable TLS key": func(running string) string {
			return withServer(running, fmt.Sprintf("  listen_address_tls: \"127.0.0.1:0\"\n"+
				"  tls_cert_file: %q\n  tls_key_file: %q\n", absent, absent))
		},
		"unopenable new event log": func(running string) string {
			return strings.Replace(running, "events.log", "absent/events.log", 1)
		},
		"unbindable address": func(running string) string {
			return withServer(running, fmt.Sprintf("  listen_address_tls: %q\n", busy)+tlsFileSettings(t))
		},
	}
}

func tlsFileSettings(t *testing.T) string {
	t.Helper()
	cert, key := generateSelfSignedCert(t)
	return fmt.Sprintf("  tls_cert_file: %q\n  tls_key_file: %q\n", cert, key)
}

// rotate renames the event log away, as logrotate does before it signals.
func rotate(t *testing.T, path string) (rotated string) {
	t.Helper()
	rotated = path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	return rotated
}

// SIGHUP is how logrotate asks for the event logfile to be reopened, so a
// reload rejected for any reason still reopens the one in force.
func TestRejectedReload_ReopensTheEventLog(t *testing.T) {
	for name, broken := range rejectedReloads(t) {
		t.Run(name, func(t *testing.T) {
			srv, addr, eventPath := startEventLogServer(t, "")
			running := string(readFile(t, srv.configPath))
			cfgBefore := srv.config.Load()
			logAccept("/bin/before-rotation")
			rotated := rotate(t, eventPath)
			writeFile(t, srv.configPath, []byte(broken(running)))
			logs := captureAllLogs(t)

			srv.reload()

			output := logs.String()
			if srv.config.Load() != cfgBefore {
				t.Fatalf("reload was not rejected:\n%s", output)
			}
			report := lineContaining(output, "Config reload rejected")
			for _, want := range []string{
				"level=ERROR", "stay in force", "listen_address=" + addr,
				"eventlog_type=logfile", "eventlog_path=" + eventPath, "log_level=INFO",
			} {
				if !strings.Contains(report, want) {
					t.Errorf("rejection = %q, want it to contain %q", report, want)
				}
			}
			logAccept("/bin/after-rejection")
			if !fileContains(t, eventPath, "/bin/after-rejection") {
				t.Error("next event is not in the recreated logfile")
			}
			if fileContains(t, rotated, "/bin/after-rejection") {
				t.Error("next event went to the rotated file")
			}
			if !fileContains(t, rotated, "/bin/before-rotation") {
				t.Error("event written before the rotation was lost")
			}
		})
	}
}

// Every further rotation is served too: a configuration file left broken does
// not stop the second one.
func TestRejectedReload_ReopensOnEveryRotation(t *testing.T) {
	srv, _, eventPath := startEventLogServer(t, "")
	writeFile(t, srv.configPath, []byte("server: [\n"))
	for i := range 3 {
		command := fmt.Sprintf("/bin/rotation-%d", i)
		rotate(t, eventPath)

		srv.reload()

		logAccept(command)
		if !fileContains(t, eventPath, command) {
			t.Fatalf("rotation %d: event not in the recreated logfile", i)
		}
	}
}

// When the logfile in force cannot be reopened, events keep going to the file
// already open and the failure is reported.
func TestRejectedReload_FailedReopenKeepsTheOpenFile(t *testing.T) {
	cases := map[string]func(t *testing.T, path string){
		"directory in its place": func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
		},
		"symlink planted": func(t *testing.T, path string) {
			if err := os.Symlink(filepath.Join(t.TempDir(), "elsewhere"), path); err != nil {
				t.Fatalf("symlink: %v", err)
			}
		},
	}
	for name, block := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _, eventPath := startEventLogServer(t, "")
			rotated := rotate(t, eventPath)
			block(t, eventPath)
			writeFile(t, srv.configPath, []byte("server: [\n"))
			logs := captureAllLogs(t)

			srv.reload()
			logAccept("/bin/still-recorded")

			report := lineContaining(logs.String(), "could not reopen the event logfile")
			if !strings.Contains(report, "level=ERROR") {
				t.Errorf("failed reopen not reported at ERROR:\n%s", logs.String())
			}
			if !fileContains(t, rotated, "/bin/still-recorded") {
				t.Error("event lost when the logfile could not be reopened")
			}
		})
	}
}

// With no logfile in force, a rejected reload opens nothing, and in particular
// not the one the rejected file asks for.
func TestRejectedReload_OpensNoLogfileWhenNoneIsInForce(t *testing.T) {
	t.Cleanup(func() {
		if err := eventlog.Global.Close(); err != nil {
			t.Errorf("event log close: %v", err)
		}
	})
	unwanted := filepath.Join(t.TempDir(), "events.log")
	body := func(maxConnections int, eventLog string) string {
		return fmt.Sprintf("server:\n  listen_address: %q\n  max_connections: %d\n"+
			"local_storage:\n  log_directory: %q\neventlog:\n  log_type: %s\nlogfile:\n  path: %q\n",
			"127.0.0.1:0", maxConnections, t.TempDir(), eventLog, unwanted)
	}
	srv, _, configPath := startFromBody(t, body(10, "none"))
	writeFile(t, configPath, []byte(body(11, "logfile")))

	srv.reload()

	if _, err := os.Stat(unwanted); !os.IsNotExist(err) {
		t.Errorf("rejected reload touched %s: %v", unwanted, err)
	}
}
