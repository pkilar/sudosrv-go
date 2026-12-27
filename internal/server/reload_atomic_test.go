package server

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sudosrv/internal/eventlog"
)

// reloadSettings are the settings the all-or-nothing tests change between
// reloads. Every one of them differs between the running and the new
// configuration, so that any part applied on its own shows.
type reloadSettings struct {
	plainAddr, tlsAddr string
	certPath, keyPath  string
	caPath             string
	checkPeer          bool
	serverID           string
	logLevel           string
	eventLogPath       string
	logDir             string
}

func (s reloadSettings) body() string {
	return fmt.Sprintf("server:\n  listen_address: %q\n  listen_address_tls: %q\n  tls_cert_file: %q\n"+
		"  tls_key_file: %q\n  tls_cacert_file: %q\n  tls_check_peer: %t\n  server_id: %q\n"+
		"  server_operational_log_level: %q\nlocal_storage:\n  log_directory: %q\n"+
		"eventlog:\n  log_type: logfile\nlogfile:\n  path: %q\n",
		s.plainAddr, s.tlsAddr, s.certPath, s.keyPath, s.caPath, s.checkPeer, s.serverID,
		s.logLevel, s.logDir, s.eventLogPath)
}

// reloadFixture is a server running the "old" settings, with the "new" ones
// ready to be written and reloaded.
type reloadFixture struct {
	srv        *Server
	configPath string
	tlsAddr    string
	ca         *caFixture
	running    reloadSettings
	next       reloadSettings
}

func newReloadFixture(t *testing.T) *reloadFixture {
	t.Helper()
	t.Cleanup(func() {
		if err := eventlog.Global.Close(); err != nil {
			t.Errorf("event log close: %v", err)
		}
	})
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "srv.pem"), filepath.Join(dir, "srv.key")
	writeKeyPairAt(t, certPath, keyPath, 1)
	ca := newCA(t, dir)

	running := reloadSettings{
		plainAddr:    fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t)),
		tlsAddr:      "127.0.0.1:0",
		certPath:     certPath,
		keyPath:      keyPath,
		caPath:       ca.caPEMPath,
		checkPeer:    true,
		serverID:     "old",
		logLevel:     "info",
		eventLogPath: filepath.Join(dir, "old-events.log"),
		logDir:       filepath.Join(dir, "logs"),
	}
	next := running
	next.plainAddr = fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	next.checkPeer = false
	next.serverID = "new"
	next.logLevel = "debug"
	next.eventLogPath = filepath.Join(dir, "new-events.log")

	srv, _, configPath := startFromBody(t, running.body())
	f := &reloadFixture{srv: srv, configPath: configPath, ca: ca, running: running, next: next}
	for _, l := range srv.listeners {
		if l.isTLS {
			f.tlsAddr = l.ln.Addr().String()
		}
	}
	return f
}

func (f *reloadFixture) reload(t *testing.T, s reloadSettings) {
	t.Helper()
	writeFile(t, f.configPath, []byte(s.body()))
	f.srv.reload()
}

// serverIDAt runs a command over the plaintext listener on addr and returns the
// server_id it announced.
func serverIDAt(t *testing.T, addr, command string) string {
	t.Helper()
	client := dialTestClient(t, addr)
	hello := client.exchange(t, helloMessage()).GetHello()
	if hello == nil {
		t.Fatal("no ServerHello")
	}
	if reply := client.exchange(t, ioAccept(command)); reply.GetLogId() == "" {
		t.Fatalf("reply to AcceptMessage = %v, want a log_id", reply)
	}
	return hello.GetServerId()
}

func fileContains(t *testing.T, path, text string) bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false
		}
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.Contains(string(data), text)
}

// captureAllLogs collects every record the daemon logs for the rest of the test.
func captureAllLogs(t *testing.T) *logCapture {
	t.Helper()
	capture := &logCapture{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(capture, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return capture
}

// A reload in which any one step fails leaves every part of the running
// configuration in force, and says so truthfully.
func TestReload_FailureLeavesEverythingAsItWas(t *testing.T) {
	cases := map[string]func(t *testing.T, s *reloadSettings){
		"invalid certificate": func(t *testing.T, s *reloadSettings) {
			s.certPath = filepath.Join(t.TempDir(), "bad.pem")
			writeFile(t, s.certPath, []byte("not a certificate"))
		},
		"invalid CA bundle": func(t *testing.T, s *reloadSettings) {
			s.checkPeer = true
			s.plainAddr = "127.0.0.1:0"
			s.caPath = filepath.Join(t.TempDir(), "bad-ca.pem")
			writeFile(t, s.caPath, []byte("not a certificate"))
		},
		"unopenable event log": func(t *testing.T, s *reloadSettings) {
			s.eventLogPath = filepath.Join(t.TempDir(), "absent", "events.log")
		},
		"unbindable plaintext address": func(t *testing.T, s *reloadSettings) {
			s.plainAddr = occupiedAddress(t)
		},
		// The plaintext address is bound first, so this failure also has a
		// listener of its own to give back.
		"unbindable TLS address": func(t *testing.T, s *reloadSettings) {
			s.tlsAddr = occupiedAddress(t)
		},
		"unknown log level": func(_ *testing.T, s *reloadSettings) {
			s.logLevel = "chatty"
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			f := newReloadFixture(t)
			client := f.ca.issueClient(t, t.TempDir(), "host")
			cfgBefore := f.srv.config.Load()
			listenersBefore := append([]*boundListener(nil), f.srv.listeners...)
			broken := f.next
			breakIt(t, &broken)

			logs := captureAllLogs(t)
			f.reload(t, broken)
			output := logs.String()

			if !strings.Contains(output, "Config reload rejected") || !strings.Contains(output, "keeping previous config") {
				t.Errorf("rejection not logged:\n%s", output)
			}
			for _, claim := range []string{
				"Config reload complete", "TLS files re-read", "Client certificate authentication enabled",
				"log level changed", "Started listener", "Stopped listener",
			} {
				if strings.Contains(output, claim) {
					t.Errorf("rejected reload logged %q:\n%s", claim, output)
				}
			}

			if f.srv.config.Load() != cfgBefore {
				t.Error("configuration replaced")
			}
			if got := f.srv.logLevel.Level(); got != slog.LevelInfo {
				t.Errorf("log level = %v, want INFO", got)
			}
			if err := dialTLS(t, f.tlsAddr, f.running.certPath, nil); err == nil {
				t.Error("client certificate checking was switched off")
			}
			if err := dialTLS(t, f.tlsAddr, f.running.certPath, []tls.Certificate{client}); err != nil {
				t.Errorf("client with a certificate refused: %v", err)
			}
			if len(f.srv.listeners) != len(listenersBefore) {
				t.Fatalf("listener count = %d, want %d", len(f.srv.listeners), len(listenersBefore))
			}
			for i, l := range listenersBefore {
				if f.srv.listeners[i] != l {
					t.Errorf("listener %d replaced", i)
				}
			}
			if broken.plainAddr == f.next.plainAddr && dialable(t, broken.plainAddr) {
				t.Errorf("listener bound by the rejected reload is still open on %s", broken.plainAddr)
			}
			if got := serverIDAt(t, f.running.plainAddr, "/bin/after-rejection"); got != "old" {
				t.Errorf("server_id = %q, want old", got)
			}
			if !fileContains(t, f.running.eventLogPath, "/bin/after-rejection") {
				t.Error("event not written to the previous event log")
			}
			if fileContains(t, f.next.eventLogPath, "/bin/after-rejection") {
				t.Error("event written to the rejected event log")
			}
		})
	}
}

func TestReload_SuccessAppliesEverything(t *testing.T) {
	f := newReloadFixture(t)
	logs := captureAllLogs(t)

	f.reload(t, f.next)

	if output := logs.String(); !strings.Contains(output, "Config reload complete") {
		t.Fatalf("reload did not complete:\n%s", output)
	}
	if got := f.srv.logLevel.Level(); got != slog.LevelDebug {
		t.Errorf("log level = %v, want DEBUG", got)
	}
	if err := dialTLS(t, f.tlsAddr, f.running.certPath, nil); err != nil {
		t.Errorf("certificate-less client refused although tls_check_peer is now off: %v", err)
	}
	if dialable(t, f.running.plainAddr) {
		t.Errorf("removed listener on %s still accepts", f.running.plainAddr)
	}
	if got := serverIDAt(t, f.next.plainAddr, "/bin/after-reload"); got != "new" {
		t.Errorf("server_id = %q, want new", got)
	}
	if !fileContains(t, f.next.eventLogPath, "/bin/after-reload") {
		t.Error("event not written to the new event log")
	}
	if fileContains(t, f.running.eventLogPath, "/bin/after-reload") {
		t.Error("event still written to the previous event log")
	}
}

// A rejected reload must not get in the way of the corrected one that follows.
func TestReload_CorrectedConfigurationAppliesAfterARejection(t *testing.T) {
	f := newReloadFixture(t)
	broken := f.next
	broken.eventLogPath = filepath.Join(t.TempDir(), "absent", "events.log")

	f.reload(t, broken)
	f.reload(t, f.next)

	if got := serverIDAt(t, f.next.plainAddr, "/bin/corrected"); got != "new" {
		t.Errorf("server_id = %q, want new", got)
	}
	if !fileContains(t, f.next.eventLogPath, "/bin/corrected") {
		t.Error("event not written to the new event log")
	}
}

// Turning TLS on by reload is part of the same transaction: a later failure
// leaves no TLS listener and no TLS configuration behind.
func TestReload_RejectedTLSActivationLeavesNoTLSListener(t *testing.T) {
	t.Cleanup(func() {
		if err := eventlog.Global.Close(); err != nil {
			t.Errorf("event log close: %v", err)
		}
	})
	f := newMutualTLSFiles(t)
	plain := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	tlsAddr := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	body := func(extra string) []byte {
		return []byte(fmt.Sprintf("server:\n  listen_address: %q\n%slocal_storage:\n  log_directory: %q\n",
			plain, extra, t.TempDir()))
	}
	srv, _, configPath := startFromBody(t, string(body("")))
	withTLS := fmt.Sprintf("  listen_address_tls: %q\n  tls_cert_file: %q\n  tls_key_file: %q\n",
		tlsAddr, f.certPath, f.keyPath)

	writeFile(t, configPath, append(body(withTLS),
		fmt.Sprintf("eventlog:\n  log_type: logfile\nlogfile:\n  path: %q\n",
			filepath.Join(t.TempDir(), "absent", "events.log"))...))
	srv.reload()
	if srv.tlsProvider != nil || len(srv.listeners) != 1 || dialable(t, tlsAddr) {
		t.Fatalf("rejected reload left TLS behind: provider=%v listeners=%d", srv.tlsProvider, len(srv.listeners))
	}

	writeFile(t, configPath, append(body(withTLS), "eventlog:\n  log_type: none\n"...))
	srv.reload()
	client := f.ca.issueClient(t, t.TempDir(), "host")
	dialSession(t, tlsAddr, f.certPath, client, nil)
}

// occupiedAddress is a loopback address something else is already listening on.
func occupiedAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}
