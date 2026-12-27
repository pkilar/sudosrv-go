package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// startFromBody starts a server from a new config file holding body, so that a
// test can rewrite the file and reload. It returns the server, its first
// listener's address and the file's path.
func startFromBody(t *testing.T, body string) (srv *Server, addr, configPath string) {
	t.Helper()
	configPath = filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, configPath, []byte(body))
	srv, addr = startFromConfigFile(t, configPath)
	return srv, addr, configPath
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

// mutualTLSFiles is a server certificate and a client CA bundle on disk, with
// the configuration that serves them.
type mutualTLSFiles struct {
	certPath, keyPath string
	ca                *caFixture
	body              string
}

func newMutualTLSFiles(t *testing.T) mutualTLSFiles {
	t.Helper()
	dir := t.TempDir()
	f := mutualTLSFiles{
		certPath: filepath.Join(dir, "srv.pem"),
		keyPath:  filepath.Join(dir, "srv.key"),
		ca:       newCA(t, dir),
	}
	writeKeyPairAt(t, f.certPath, f.keyPath, 1)
	f.body = fmt.Sprintf("server:\n  listen_address_tls: \"127.0.0.1:0\"\n  tls_cert_file: %q\n  tls_key_file: %q\n"+
		"  tls_cacert_file: %q\n  tls_check_peer: true\nlocal_storage:\n  log_directory: %q\neventlog:\n  log_type: none\n",
		f.certPath, f.keyPath, f.ca.caPEMPath, filepath.Join(dir, "logs"))
	return f
}

// dialSession opens a TLS connection and completes the hello exchange, leaving
// the connection open for more messages.
func dialSession(t *testing.T, addr, serverCertPath string, cert tls.Certificate, cache tls.ClientSessionCache) (testClient, *tls.Conn) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		RootCAs:            serverRoots(t, serverCertPath),
		ServerName:         "localhost",
		Certificates:       []tls.Certificate{cert},
		ClientSessionCache: cache,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	client := testClient{conn: conn, proc: protocol.NewProcessor(conn, conn)}
	if reply := client.exchange(t, helloMessage()); reply.GetHello() == nil {
		t.Fatalf("reply to ClientHello = %v, want a ServerHello", reply)
	}
	return client, conn
}

func helloMessage() *pb.ClientMessage {
	return &pb.ClientMessage{Type: &pb.ClientMessage_HelloMsg{HelloMsg: &pb.ClientHello{ClientId: "test"}}}
}

// Replacing the CA bundle under its unchanged path and reloading must move
// trust to the new CA: a client under the removed one is refused, a client
// under the new one is accepted, and a session already open is left alone.
func TestReload_ReReadsReplacedCABundle(t *testing.T) {
	f := newMutualTLSFiles(t)
	srv, addr, _ := startFromBody(t, f.body)

	rotatedDir := t.TempDir()
	rotated := newCA(t, rotatedDir)
	removed := f.ca.issueClient(t, rotatedDir, "removed")
	added := rotated.issueClient(t, rotatedDir, "added")

	if err := dialTLSForcingCert(t, addr, f.certPath, removed); err != nil {
		t.Fatalf("client of the configured CA refused before the rotation: %v", err)
	}
	if err := dialTLSForcingCert(t, addr, f.certPath, added); err == nil {
		t.Fatal("client of the not yet configured CA accepted before the rotation")
	}
	open, _ := dialSession(t, addr, f.certPath, removed, nil)

	writeFile(t, f.ca.caPEMPath, readFile(t, rotated.caPEMPath))
	srv.reload()

	if err := dialTLSForcingCert(t, addr, f.certPath, removed); err == nil {
		t.Error("client of the removed CA still accepted after the reload")
	}
	if err := dialTLSForcingCert(t, addr, f.certPath, added); err != nil {
		t.Errorf("client of the new CA refused after the reload: %v", err)
	}
	if reply := open.exchange(t, ioAccept("/bin/true")); reply.GetLogId() == "" {
		t.Errorf("session opened before the reload: reply = %v, want a log_id", reply)
	}
}

// A session ticket issued under a CA must not let its holder back in once that
// CA has been removed from the bundle.
func TestReload_RemovedCACannotResumeSessions(t *testing.T) {
	f := newMutualTLSFiles(t)
	srv, addr, _ := startFromBody(t, f.body)
	rotatedDir := t.TempDir()
	rotated := newCA(t, rotatedDir)
	removed := f.ca.issueClient(t, rotatedDir, "removed")

	cache := tls.NewLRUClientSessionCache(4)
	dialSession(t, addr, f.certPath, removed, cache)
	if _, conn := dialSession(t, addr, f.certPath, removed, cache); !conn.ConnectionState().DidResume {
		t.Fatal("the second connection did not resume, so this test cannot show anything about resumption")
	}

	writeFile(t, f.ca.caPEMPath, readFile(t, rotated.caPEMPath))
	srv.reload()

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		RootCAs:            serverRoots(t, f.certPath),
		ServerName:         "localhost",
		Certificates:       []tls.Certificate{removed},
		ClientSessionCache: cache,
	})
	if err != nil {
		// TLS 1.3: the client's handshake is done before the server judges it.
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if conn.ConnectionState().DidResume {
		t.Error("a ticket issued under the removed CA was resumed")
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	// The refusal is an alert on the first read: the resumption is declined,
	// and the certificate then asked for does not chain to the new CA.
	_, err = conn.Read(make([]byte, 1))
	alert, ok := errors.AsType[*net.OpError](err)
	if !ok || alert.Op != "remote error" || alert.Err.Error() != "tls: unknown certificate authority" {
		t.Errorf("read = %v, want the server's \"unknown certificate authority\" alert", err)
	}
}

// padded appends newlines, which PEM decoding ignores, until data is size bytes.
func padded(t *testing.T, data []byte, size int) []byte {
	t.Helper()
	if len(data) > size {
		t.Fatalf("cannot pad %d bytes down to %d", len(data), size)
	}
	for len(data) < size {
		data = append(data, '\n')
	}
	return data
}

// A certificate replaced without changing its size or modification time looks
// unchanged to the per-handshake freshness check. A reload reads it anyway.
func TestReload_ServesReplacedCertificateWithUnchangedSizeAndModTime(t *testing.T) {
	f := newMutualTLSFiles(t)
	const size = 2048
	stamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	install := func(certPEM, keyPEM []byte) {
		t.Helper()
		for path, data := range map[string][]byte{f.certPath: certPEM, f.keyPath: keyPEM} {
			writeFile(t, path, padded(t, data, size))
			if err := os.Chtimes(path, stamp, stamp); err != nil {
				t.Fatalf("Chtimes %s: %v", path, err)
			}
		}
	}
	install(readFile(t, f.certPath), readFile(t, f.keyPath))
	srv, addr, _ := startFromBody(t, f.body)

	next := t.TempDir()
	nextCert, nextKey := filepath.Join(next, "srv.pem"), filepath.Join(next, "srv.key")
	writeKeyPairAt(t, nextCert, nextKey, 2)
	roots := serverRoots(t, f.certPath)
	if !roots.AppendCertsFromPEM(readFile(t, nextCert)) {
		t.Fatal("replacement certificate is not usable PEM")
	}
	install(readFile(t, nextCert), readFile(t, nextKey))

	client := f.ca.issueClient(t, t.TempDir(), "serial-probe")
	if got := servedSerialWithClient(t, addr, roots, client); got.Int64() != 1 {
		t.Fatalf("before the reload: served serial %v, want 1 (the replacement is meant to be invisible to a stat)", got)
	}
	srv.reload()
	if got := servedSerialWithClient(t, addr, roots, client); got.Int64() != 2 {
		t.Errorf("after the reload: served serial %v, want 2", got)
	}
}

// servedSerialWithClient reports the serial of the server certificate, offering
// a client certificate so that the handshake completes on a mutual TLS server.
func servedSerialWithClient(t *testing.T, addr string, roots *x509.CertPool, client tls.Certificate) *big.Int {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		RootCAs:      roots,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{client},
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber
}

// Reloading with nothing changed re-reads the files and disturbs nothing.
func TestReload_UnchangedTLSFilesKeepServing(t *testing.T) {
	f := newMutualTLSFiles(t)
	srv, addr, _ := startFromBody(t, f.body)
	listener := srv.listeners[0]
	client := f.ca.issueClient(t, t.TempDir(), "host")
	open, _ := dialSession(t, addr, f.certPath, client, nil)

	srv.reload()
	srv.reload()

	if len(srv.listeners) != 1 || srv.listeners[0] != listener {
		t.Fatal("the TLS listener was rebound by a reload that changed nothing")
	}
	if err := dialTLS(t, addr, f.certPath, []tls.Certificate{client}); err != nil {
		t.Errorf("new client refused after the reload: %v", err)
	}
	if err := dialTLS(t, addr, f.certPath, nil); err == nil {
		t.Error("certificate-less client accepted after the reload")
	}
	if reply := open.exchange(t, ioAccept("/bin/true")); reply.GetLogId() == "" {
		t.Errorf("session opened before the reload: reply = %v, want a log_id", reply)
	}
}

// A bundle caught half written must not replace the trust in force.
func TestReload_UnreadableCABundleKeepsPreviousTrust(t *testing.T) {
	f := newMutualTLSFiles(t)
	srv, addr, _ := startFromBody(t, f.body)
	client := f.ca.issueClient(t, t.TempDir(), "host")

	for name, damage := range map[string]func(){
		"empty": func() { writeFile(t, f.ca.caPEMPath, nil) },
		"truncated": func() {
			writeFile(t, f.ca.caPEMPath, []byte("-----BEGIN CERTIFICATE-----\nMIIB"))
		},
		"missing": func() {
			if err := os.Remove(f.ca.caPEMPath); err != nil && !os.IsNotExist(err) {
				t.Fatalf("remove: %v", err)
			}
		},
	} {
		damage()
		srv.reload()
		if err := dialTLS(t, addr, f.certPath, []tls.Certificate{client}); err != nil {
			t.Errorf("%s bundle: client of the previous CA refused: %v", name, err)
		}
		if err := dialTLS(t, addr, f.certPath, nil); err == nil {
			t.Errorf("%s bundle: certificate-less client accepted", name)
		}
	}
}

// A reload that drops the TLS listener has no TLS files to read, so their
// absence must not get the reload refused.
func TestReload_RemovingTLSListenerNeedsNoTLSFiles(t *testing.T) {
	f := newMutualTLSFiles(t)
	srv, addr, configPath := startFromBody(t, f.body)

	writeFile(t, configPath, []byte(fmt.Sprintf("server:\n  listen_address: \"127.0.0.1:0\"\nlocal_storage:\n  log_directory: %q\neventlog:\n  log_type: none\n",
		t.TempDir())))
	srv.reload()

	if len(srv.listeners) != 1 || srv.listeners[0].isTLS {
		t.Fatalf("listeners after the reload = %+v, want the plaintext one only", srv.listeners)
	}
	if dialable(t, addr) {
		t.Errorf("the removed TLS listener on %s still accepts", addr)
	}
}
