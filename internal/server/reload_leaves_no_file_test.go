// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// namesIn lists the entries of dir.
func namesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// A reload that names a new event logfile and is rejected, at whichever step,
// does not create it, and leaves no listener bound.
func TestRejectedReloadLeavesNothingNewBehind(t *testing.T) {
	type settings struct {
		listen, serverExtra, logfile, tail string
	}
	cases := map[string]struct {
		change func(t *testing.T, s *settings)
		cause  string
	}{
		"file does not parse": {
			func(_ *testing.T, s *settings) { s.tail = "broken: [\n" },
			"could not load config",
		},
		"file does not validate": {
			func(_ *testing.T, s *settings) { s.serverExtra = "  server_timeout: -1s\n" },
			"validation failed",
		},
		"change needs a restart": {
			func(_ *testing.T, s *settings) { s.serverExtra = "  max_connections: 5\n" },
			"change requires restart",
		},
		"TLS files unusable": {
			func(t *testing.T, s *settings) {
				bad := filepath.Join(t.TempDir(), "bad.pem")
				writeFile(t, bad, []byte("not a certificate"))
				s.serverExtra = fmt.Sprintf("  listen_address_tls: \"127.0.0.1:0\"\n  tls_cert_file: %q\n  tls_key_file: %q\n", bad, bad)
			},
			"TLS parameters could not be applied",
		},
		"listener cannot be bound": {
			func(t *testing.T, s *settings) { s.listen = occupiedAddress(t) },
			"listeners could not be rebuilt",
		},
		"event log cannot be opened": {
			func(t *testing.T, s *settings) {
				s.logfile = filepath.Join(filepath.Dir(s.logfile), "absent", "prepared.log")
				s.listen = fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
			},
			"event log could not be reconfigured",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, addr, eventPath := startEventLogServer(t, "")
			dir := filepath.Dir(eventPath)
			s := settings{listen: addr, logfile: filepath.Join(dir, "prepared.log")}
			tc.change(t, &s)
			writeFile(t, srv.configPath, fmt.Appendf(nil,
				"server:\n  listen_address: %q\n%slocal_storage:\n  log_directory: %q\n"+
					"eventlog:\n  log_type: logfile\nlogfile:\n  path: %q\n%s",
				s.listen, s.serverExtra, filepath.Join(dir, "io"), s.logfile, s.tail))
			before := namesIn(t, dir)
			logs := captureAllLogs(t)

			srv.reload()

			if output := logs.String(); !strings.Contains(output, "Config reload rejected") || !strings.Contains(output, tc.cause) {
				t.Fatalf("reload was not rejected because %q:\n%s", tc.cause, output)
			}
			if after := namesIn(t, dir); !slices.Equal(before, after) {
				t.Errorf("directory holds %v, want %v as before", after, before)
			}
			// What the plan had bound is free again.
			if s.listen != addr && name != "listener cannot be bound" {
				l, err := net.Listen("tcp", s.listen)
				if err != nil {
					t.Fatalf("the new address is still taken: %v", err)
				}
				_ = l.Close()
			}
		})
	}
}
