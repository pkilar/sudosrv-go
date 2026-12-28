// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const daemonConfigEnv = "SUDOSRV_TEST_DAEMON_CONFIG"

// TestHelperDaemon is not a test. It runs the daemon in the child process that
// startDaemon makes of this test binary.
func TestHelperDaemon(t *testing.T) {
	configPath := os.Getenv(daemonConfigEnv)
	if configPath == "" {
		t.Skip("only runs as the child of another test")
	}
	level, off := "debug", false
	if err := runApplication(&CommandLineFlags{
		ConfigFile: &configPath, LogLevel: &level, Validate: &off, DryRun: &off,
	}); err != nil {
		handleApplicationError(err)
	}
	os.Exit(exitSuccess)
}

// daemonProcess is a daemon running in a child process, whose configuration
// file is a FIFO: every read of it blocks until the test supplies the content,
// which puts the daemon at a known point.
type daemonProcess struct {
	cmd    *exec.Cmd
	config string
	lines  chan string // the daemon's log; closed when it exits
}

func startDaemon(t *testing.T) *daemonProcess {
	t.Helper()
	config := filepath.Join(t.TempDir(), "config.yaml")
	if err := syscall.Mkfifo(config, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelperDaemon$")
	cmd.Env = append(os.Environ(), daemonConfigEnv+"="+config)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	d := &daemonProcess{cmd: cmd, config: config, lines: make(chan string, 1000)}
	go func() {
		defer close(d.lines)
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			d.lines <- scanner.Text()
		}
	}()
	return d
}

// signal sends sig to the daemon.
func (d *daemonProcess) signal(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := d.cmd.Process.Signal(sig); err != nil {
		t.Fatalf("Signal(%v): %v", sig, err)
	}
}

// feedConfig waits for the daemon to open its configuration, calls meanwhile
// while it is blocked reading, and then gives it body.
func (d *daemonProcess) feedConfig(t *testing.T, body string, meanwhile func()) {
	t.Helper()
	opened := make(chan *os.File, 1)
	go func() {
		// Blocks until there is a reader.
		f, err := os.OpenFile(d.config, os.O_WRONLY, 0)
		if err != nil {
			f = nil
		}
		opened <- f
	}()
	var f *os.File
	select {
	case f = <-opened:
	case <-time.After(20 * time.Second):
		// Become the reader, so that the goroutine above ends.
		if r, err := os.OpenFile(d.config, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			defer r.Close()
			if f := <-opened; f != nil {
				f.Close()
			}
		}
		t.Fatal("the daemon did not open its configuration file")
	}
	if f == nil {
		t.Fatal("could not open the configuration FIFO")
	}
	if meanwhile != nil {
		meanwhile()
	}
	if _, err := io.WriteString(f, body); err != nil {
		t.Fatalf("write configuration: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close configuration: %v", err)
	}
}

// expect reads the daemon's log up to the first line containing want.
func (d *daemonProcess) expect(t *testing.T, want string) {
	t.Helper()
	var seen []string
	timeout := time.After(20 * time.Second)
	for {
		select {
		case line, ok := <-d.lines:
			if !ok {
				t.Fatalf("daemon exited (%v) without logging %q; log:\n%s", d.cmd.Wait(), want, strings.Join(seen, "\n"))
			}
			if strings.Contains(line, want) {
				return
			}
			seen = append(seen, line)
		case <-timeout:
			t.Fatalf("daemon did not log %q; log:\n%s", want, strings.Join(seen, "\n"))
		}
	}
}

// A SIGHUP that arrives while the daemon is starting does not kill it: the
// reload it asks for runs once startup is complete. The level given with
// -log-level stays in force over the configured one, and SIGTERM still ends the
// daemon cleanly.
func TestSighupDuringStartupIsDeferred(t *testing.T) {
	config := "server:\n  mode: local\n  listen_address: \"127.0.0.1:0\"\n" +
		"  server_operational_log_level: error\n" +
		"local_storage:\n  log_directory: \"" + t.TempDir() + "\"\neventlog:\n  log_type: none\n"

	d := startDaemon(t)
	d.feedConfig(t, config, func() { d.signal(t, syscall.SIGHUP) })
	d.expect(t, "Server started successfully")
	d.expect(t, "SIGHUP received")
	d.feedConfig(t, config, nil) // the deferred reload reading the file
	d.expect(t, "the log level given on the command line stays in force")
	d.expect(t, "Config reload complete")

	// Logged at info level, so only if the command line still decides.
	d.signal(t, syscall.SIGTERM)
	d.expect(t, "Shutdown signal received")
	d.expect(t, "Server shutdown completed")
	for range d.lines {
	}
	if err := d.cmd.Wait(); err != nil {
		t.Errorf("daemon exit after SIGTERM: %v", err)
	}
}
