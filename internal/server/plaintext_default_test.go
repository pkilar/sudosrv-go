// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// writeListenerConfig writes a local-mode config whose listener keys are exactly
// the lines in listeners: a key that is not named there is absent from the file.
func writeListenerConfig(t *testing.T, path, certPath, keyPath, listeners string) {
	t.Helper()
	body := fmt.Sprintf("server:\n  mode: \"local\"\n%s  tls_cert_file: %q\n  tls_key_file: %q\n"+
		"local_storage:\n  log_directory: %q\neventlog:\n  log_type: none\n",
		listeners, certPath, keyPath, filepath.Join(filepath.Dir(path), "logs"))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

const tlsListenerLine = "  listen_address_tls: \"127.0.0.1:0\"\n"

func plaintextListenerLine(addr string) string {
	return fmt.Sprintf("  listen_address: %q\n", addr)
}

// trustingTLSConfig verifies the test server's self-signed certificate.
func trustingTLSConfig(t *testing.T, certPath string) *tls.Config {
	t.Helper()
	return &tls.Config{RootCAs: serverRoots(t, certPath), ServerName: "localhost"}
}

// bindable reports whether addr is free.
func bindable(addr string) bool {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	return l.Close() == nil
}

func TestTLSOnlyConfigOpensNoPlaintextListener(t *testing.T) {
	const builtin = "127.0.0.1:30343"
	certPath, keyPath := generateSelfSignedCert(t)
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	writeListenerConfig(t, configPath, certPath, keyPath, tlsListenerLine)

	// The port can only be probed if nothing else on this host holds it.
	wasFree := bindable(builtin)
	srv, _ := startFromConfigFile(t, configPath)

	if len(srv.listeners) != 1 || !srv.listeners[0].isTLS {
		t.Fatalf("got %d listeners, want the TLS one alone", len(srv.listeners))
	}
	if wasFree && !bindable(builtin) {
		t.Errorf("%s is taken: a TLS-only server is listening in plaintext", builtin)
	}
}

func TestListenerPlanFollowsTheFile(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name      string
		listeners string
		want      []string // address, prefixed with "tls " for the TLS listener
	}{
		{"NothingSet", "", []string{"127.0.0.1:30343"}},
		{"TLSOnly", tlsListenerLine, []string{"tls 127.0.0.1:0"}},
		{"Both", plaintextListenerLine("127.0.0.1:9000") + tlsListenerLine, []string{"127.0.0.1:9000", "tls 127.0.0.1:0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "config.yaml")
			writeListenerConfig(t, path, "/x.crt", "/x.key", tt.listeners)
			cfg, err := config.LoadConfig(path)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			var got []string
			for _, w := range listenerSet(cfg) {
				if w.isTLS {
					w.addr = "tls " + w.addr
				}
				got = append(got, w.addr)
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("listeners = %v, want %v", got, tt.want)
			}
		})
	}
}

// Removing listen_address from a running two-listener server has to close the
// plaintext port, not move it to the built-in default, and leave the TLS
// listener and its connections alone.
func TestReload_RemovingListenAddressClosesPlaintextListener(t *testing.T) {
	certPath, keyPath := generateSelfSignedCert(t)
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	plainAddr := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	writeListenerConfig(t, configPath, certPath, keyPath, plaintextListenerLine(plainAddr)+tlsListenerLine)
	srv, _ := startFromConfigFile(t, configPath)

	if len(srv.listeners) != 2 || !dialable(t, plainAddr) {
		t.Fatalf("got %d listeners before the reload, want plaintext and TLS", len(srv.listeners))
	}
	tlsListener := srv.listeners[1]
	tlsAddr := tlsListener.ln.Addr().String()
	held, err := dialTLSConn(t, tlsAddr, trustingTLSConfig(t, certPath))
	if err != nil {
		t.Fatalf("dial TLS before the reload: %v", err)
	}
	defer held.Close()

	writeListenerConfig(t, configPath, certPath, keyPath, tlsListenerLine)
	srv.reload()

	if dialable(t, plainAddr) {
		t.Errorf("plaintext listener on %s survived the reload to TLS only", plainAddr)
	}
	if len(srv.listeners) != 1 || srv.listeners[0] != tlsListener {
		t.Fatalf("got %d listeners after the reload, want the original TLS listener alone", len(srv.listeners))
	}
	if got := srv.config.Load().Server.ListenAddress; got != "" {
		t.Errorf("stored listen_address = %q, want none", got)
	}

	if err := held.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	proc := protocol.NewProcessor(held, held)
	if err := proc.WriteClientMessage(&pb.ClientMessage{
		Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "held"}},
	}); err != nil {
		t.Fatalf("ClientHello on the connection held across the reload: %v", err)
	}
	reply, err := proc.ReadServerMessage()
	if err != nil {
		t.Fatalf("ServerHello on the connection held across the reload: %v", err)
	}
	if reply.GetHello() == nil {
		t.Errorf("reply = %T, want ServerHello", reply.GetType())
	}
	if err := serverAnswersHello(t, tlsAddr, trustingTLSConfig(t, certPath)); err != nil {
		t.Errorf("new TLS connection after the reload: %v", err)
	}
}

// A reload that would put an unauthenticated port on the network next to
// tls_check_peer is refused as a whole.
func TestReload_RefusesCheckPeerWithExposedPlaintextListener(t *testing.T) {
	certPath, keyPath := generateSelfSignedCert(t)
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	writeListenerConfig(t, configPath, certPath, keyPath, tlsListenerLine)
	srv, tlsAddr := startFromConfigFile(t, configPath)
	before := srv.config.Load()

	exposed := fmt.Sprintf("0.0.0.0:%d", freeTCPPort(t))
	// The bundle is named so that only the listener can be what is refused.
	writeListenerConfig(t, configPath, certPath, keyPath,
		plaintextListenerLine(exposed)+tlsListenerLine+
			fmt.Sprintf("  tls_check_peer: true\n  tls_cacert_file: %q\n", certPath))
	srv.reload()

	if srv.config.Load() != before {
		t.Error("the refused configuration was stored")
	}
	if len(srv.listeners) != 1 || !srv.listeners[0].isTLS {
		t.Errorf("got %d listeners, want the TLS one alone", len(srv.listeners))
	}
	if !bindable(exposed) {
		t.Errorf("%s is taken: the refused plaintext listener was opened", exposed)
	}
	if err := serverAnswersHello(t, tlsAddr, trustingTLSConfig(t, certPath)); err != nil {
		t.Errorf("TLS connection under the kept configuration: %v", err)
	}
}
