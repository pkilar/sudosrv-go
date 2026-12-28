// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"sudosrv/internal/eventlog"
	"sudosrv/internal/server"
)

// startAndStop does what running the daemon does with the configuration at path,
// and stops the server again if it came up.
func startAndStop(t *testing.T, path string) error {
	t.Helper()
	cfg, err := loadAndValidateConfig(path)
	if err != nil {
		return err
	}
	if err := initializeRelayMode(cfg); err != nil {
		return err
	}
	srv, err := server.NewServer(cfg, path, new(slog.LevelVar))
	if err != nil {
		return err
	}
	t.Cleanup(func() { _ = eventlog.Global.Close() })
	if err := srv.Start(); err != nil {
		return err
	}

	// The server stops on a signal. This channel keeps one that arrives before
	// the server listens for it from killing the test, and is left registered
	// so that one still on its way afterwards does not either.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGTERM)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		srv.Wait(10 * time.Second)
	}()
	for {
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatalf("Kill: %v", err)
		}
		select {
		case <-stopped:
			return nil
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// tree lists everything under dir with its mode and size.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var entries []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrPermission) {
			return nil // a directory a case closed; it is listed itself
		}
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		entries = append(entries, path+" "+info.Mode().String())
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir: %v", err)
	}
	return entries
}

// -validate and -dry-run pass exactly the configurations the daemon starts with,
// and change nothing while finding out.
func TestValidationFlagsAgreeWithStartup(t *testing.T) {
	root := os.Geteuid() == 0

	mkdir := func(t *testing.T, path string, mode os.FileMode) string {
		t.Helper()
		if err := os.Mkdir(path, mode); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		return path
	}
	mkfifo := func(t *testing.T, path string) string {
		t.Helper()
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatalf("Mkfifo: %v", err)
		}
		return path
	}
	symlink := func(t *testing.T, target, path string) string {
		t.Helper()
		if err := os.Symlink(target, path); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		return path
	}
	// The configurations, each as the part that follows "server:".
	const listen = "\n  listen_address: 127.0.0.1:0\n"
	local := func(dir, rest string) string {
		return "local_storage:\n  log_directory: " + dir + "/logs\n" + rest
	}
	logfile := func(dir, path string) string {
		return listen + local(dir, "eventlog:\n  log_type: logfile\nlogfile:\n  path: "+path+"\n")
	}
	listening := func(dir, server string) string {
		return server + local(dir, "eventlog:\n  log_type: none\n")
	}
	relay := func(cache string) string {
		return "\n  mode: relay" + listen + "relay:\n  upstream_host: 127.0.0.1:1\n  relay_cache_directory: " +
			cache + "\neventlog:\n  log_type: none\n"
	}

	tests := []struct {
		name string
		// unprivileged marks a case that rests on permissions root ignores.
		unprivileged bool
		config       func(t *testing.T, dir string) string
		wantErr      string // empty when the daemon starts
	}{
		{"new logfile", false, func(t *testing.T, dir string) string {
			return logfile(dir, filepath.Join(dir, "events"))
		}, ""},
		{"writable logfile in an unwritable directory", false, func(t *testing.T, dir string) string {
			d := mkdir(t, filepath.Join(dir, "ro"), 0o700)
			writeTestFile(t, filepath.Join(d, "events"), nil)
			if err := os.Chmod(d, 0o500); err != nil {
				t.Fatalf("Chmod: %v", err)
			}
			// So that the file in it can be removed again.
			t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
			return logfile(dir, filepath.Join(d, "events"))
		}, ""},
		{"new logfile in an unwritable directory", true, func(t *testing.T, dir string) string {
			return logfile(dir, filepath.Join(mkdir(t, filepath.Join(dir, "ro"), 0o500), "events"))
		}, "logfile.path"},
		{"logfile not writable", true, func(t *testing.T, dir string) string {
			path := filepath.Join(dir, "events")
			if err := os.WriteFile(path, nil, 0o400); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			return logfile(dir, path)
		}, "logfile.path"},
		{"logfile is a FIFO", false, func(t *testing.T, dir string) string {
			return logfile(dir, mkfifo(t, filepath.Join(dir, "fifo")))
		}, "not a regular file"},
		{"logfile is a device", false, func(t *testing.T, dir string) string {
			return logfile(dir, "/dev/null")
		}, "not a regular file"},
		{"logfile directory missing", false, func(t *testing.T, dir string) string {
			return logfile(dir, filepath.Join(dir, "absent", "events"))
		}, "logfile.path"},

		{"C wildcard listen address", false, func(t *testing.T, dir string) string {
			return listening(dir, "\n  listen_address: \"*:0\"\n")
		}, "leave the host empty"},
		{"bracketed C wildcard TLS address", false, func(t *testing.T, dir string) string {
			cert, key := writeKeyPair(t, dir, "server")
			return listening(dir, "\n  listen_address_tls: \"[*]:0\"\n  tls_cert_file: "+cert+
				"\n  tls_key_file: "+key+"\n")
		}, "leave the host empty"},
		{"C wildcard API address", false, func(t *testing.T, dir string) string {
			token := filepath.Join(dir, "token")
			writeTestFile(t, token, []byte("secret\n"))
			return listening(dir, listen) + "api:\n  listen_address: \"*:0\"\n  auth_token_file: " + token + "\n"
		}, "leave the host empty"},
		{"empty listen host", false, func(t *testing.T, dir string) string {
			return listening(dir, "\n  listen_address: \":0\"\n")
		}, ""},
		{"unresolvable listen host", false, func(t *testing.T, dir string) string {
			return listening(dir, "\n  listen_address: nosuchhost.invalid:0\n")
		}, "server.listen_address"},

		{"new relay cache under missing directories", false, func(t *testing.T, dir string) string {
			return relay(filepath.Join(dir, "a", "b", "cache"))
		}, ""},
		{"own relay cache that keeps its owner out", false, func(t *testing.T, dir string) string {
			return relay(mkdir(t, filepath.Join(dir, "cache"), 0o100))
		}, ""},
		{"relay cache cannot be created", true, func(t *testing.T, dir string) string {
			return relay(filepath.Join(mkdir(t, filepath.Join(dir, "ro"), 0o500), "cache"))
		}, "relay.relay_cache_directory"},
		{"relay cache cannot be created two levels up", true, func(t *testing.T, dir string) string {
			return relay(filepath.Join(mkdir(t, filepath.Join(dir, "ro"), 0o500), "a", "cache"))
		}, "relay.relay_cache_directory"},
		{"relay cache is a link to nowhere", false, func(t *testing.T, dir string) string {
			return relay(symlink(t, filepath.Join(dir, "absent"), filepath.Join(dir, "cache")))
		}, "relay.relay_cache_directory"},
		{"relay cache below a link to nowhere", false, func(t *testing.T, dir string) string {
			link := symlink(t, filepath.Join(dir, "absent"), filepath.Join(dir, "link"))
			return relay(filepath.Join(link, "cache"))
		}, "relay.relay_cache_directory"},
		// Only its owner may set a directory's mode. As root, startup would do
		// that to a system directory, so the case must never run as root.
		{"relay cache owned by another user", true, func(t *testing.T, _ string) string {
			return relay("/usr")
		}, "owned by uid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.unprivileged && root {
				t.Skip("root ignores the permissions this rests on")
			}
			dir := t.TempDir()
			path := filepath.Join(t.TempDir(), "config.yaml")
			writeTestFile(t, path, []byte("server:"+tt.config(t, dir)))

			before := tree(t, dir)
			for _, dryRun := range []bool{false, true} {
				err := reportOnly(path, dryRun)
				if tt.wantErr == "" {
					if err != nil {
						t.Errorf("dryRun=%v: runApplication() = %v, want nil", dryRun, err)
					}
					continue
				}
				if _, ok := errors.AsType[*configError](err); !ok || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("dryRun=%v: runApplication() = %v, want a configuration error containing %q",
						dryRun, err, tt.wantErr)
				}
			}
			if after := tree(t, dir); !slices.Equal(before, after) {
				t.Errorf("checking changed the files:\nbefore %v\nafter  %v", before, after)
			}

			started := make(chan error, 1)
			go func() { started <- startAndStop(t, path) }()
			select {
			case err := <-started:
				if (err == nil) != (tt.wantErr == "") {
					t.Errorf("startup = %v, want failure: %t", err, tt.wantErr != "")
				}
			case <-time.After(30 * time.Second):
				t.Fatal("startup still blocked")
			}
		})
	}
}

// Root can write anywhere, so a check made as root has to say that it shows
// nothing about the service user.
func TestValidationSummaryNotesACheckMadeAsRoot(t *testing.T) {
	if got := validationSummary("c.yaml", 1000); got != "Configuration file c.yaml is valid" {
		t.Errorf("summary for an ordinary user = %q", got)
	}
	if got := validationSummary("c.yaml", 0); !strings.Contains(got, "service user") {
		t.Errorf("summary for root = %q, want it to name the service user", got)
	}
}
