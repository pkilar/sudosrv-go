// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logsrvclient/security_regression_test.go
package logsrvclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
	"testing"
	"time"
)

// testCA is a throwaway certificate authority.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, name string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key}
}

// bundle writes the CA certificate to a PEM file and returns its path.
func (ca testCA) bundle(t *testing.T) string {
	t.Helper()
	return writeFile(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

// server issues a server certificate for the given IP and DNS names.
func (ca testCA) server(t *testing.T, ips []net.IP, names []string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
		DNSNames:     names,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func writeFile(t *testing.T, body []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file.pem")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var loopback = []net.IP{net.IPv4(127, 0, 0, 1)}

// serveTLSOnce is serveOnce behind TLS: it completes the protocol handshake with
// whichever single client gets through the TLS one.
func serveTLSOnce(t *testing.T, serverCfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		hello(protocol.NewProcessorWithCloser(conn, conn, conn))
		<-stop
	}()
	t.Cleanup(func() { close(stop); _ = ln.Close(); <-done })
	return ln.Addr().String()
}

func tlsClientConfig(addr, caFile string) Config {
	return Config{
		ClientID:        "t",
		UpstreamHost:    addr,
		UseTLS:          true,
		TLSCACertFile:   caFile,
		ConnectTimeout:  2 * time.Second,
		ResponseTimeout: 2 * time.Second,
	}
}

// mustConnect is the positive control for the refusal tests: without it a broken
// fixture would make every one of them pass.
func mustConnect(t *testing.T, cfg Config) {
	t.Helper()
	proc, err := Connect(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Connect with a valid setup: %v", err)
	}
	_ = proc.Close()
}

// mustRefuse asserts that Connect failed and handed back no usable connection.
func mustRefuse(t *testing.T, cfg Config) error {
	t.Helper()
	proc, err := Connect(t.Context(), cfg)
	if err == nil {
		_ = proc.Close()
		t.Fatal("Connect succeeded; the session transcript would be sent to this server")
	}
	return err
}

// Pins chain verification against the configured bundle. Without it anyone who
// can intercept the connection receives the transcripts of privileged sessions.
func TestConnectRefusesServerSignedByUntrustedCA(t *testing.T) {
	trusted, rogue := newTestCA(t, "trusted"), newTestCA(t, "rogue")
	bundle := trusted.bundle(t)

	good := serveTLSOnce(t, &tls.Config{Certificates: []tls.Certificate{trusted.server(t, loopback, nil)}})
	mustConnect(t, tlsClientConfig(good, bundle))

	bad := serveTLSOnce(t, &tls.Config{Certificates: []tls.Certificate{rogue.server(t, loopback, nil)}})
	err := mustRefuse(t, tlsClientConfig(bad, bundle))
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok {
		t.Errorf("error = %v, want x509.UnknownAuthorityError", err)
	}
}

// Pins host name verification. Without it any certificate from the same CA, such
// as another host's, can impersonate the log server.
func TestConnectRefusesCertificateForAnotherHost(t *testing.T) {
	ca := newTestCA(t, "ca")
	bundle := ca.bundle(t)

	cert := ca.server(t, nil, []string{"logsrv.invalid"})
	addr := serveTLSOnce(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	err := mustRefuse(t, tlsClientConfig(addr, bundle))
	if _, ok := errors.AsType[x509.HostnameError](err); !ok {
		t.Errorf("error = %v, want x509.HostnameError", err)
	}
}

// Pins that a Config which says nothing about verification verifies. Without
// that default every caller that omits the knob talks to any TLS endpoint.
func TestConnectVerifiesTheServerByDefault(t *testing.T) {
	ca := newTestCA(t, "private")
	serverCfg := &tls.Config{Certificates: []tls.Certificate{ca.server(t, loopback, nil)}}

	// No bundle and no TLSSkipVerify: the private CA is not in the system store.
	cfg := tlsClientConfig(serveTLSOnce(t, serverCfg), "")
	err := mustRefuse(t, cfg)
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); !ok {
		t.Errorf("error = %v, want x509.UnknownAuthorityError", err)
	}

	// The same server is reachable only by asking for no verification.
	cfg.UpstreamHost = serveTLSOnce(t, serverCfg)
	cfg.TLSSkipVerify = true
	mustConnect(t, cfg)
}

// Pins that a bad CA bundle is fatal. A fall back to the system roots would trust
// the public web PKI; a fall back to no verification would trust anyone.
func TestConnectTreatsBadCABundleAsFatal(t *testing.T) {
	ca := newTestCA(t, "ca")
	serverCfg := &tls.Config{Certificates: []tls.Certificate{ca.server(t, loopback, nil)}}
	keyOnly := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a certificate")})

	for _, tc := range []struct {
		name   string
		bundle string
		want   string
		is     error
	}{
		{"missing file", filepath.Join(t.TempDir(), "absent.pem"), "read CA bundle", fs.ErrNotExist},
		{"unreadable (a directory)", t.TempDir(), "read CA bundle", nil},
		{"empty file", writeFile(t, nil), "contains no usable PEM certificates", nil},
		{"not PEM", writeFile(t, []byte("garbage\n")), "contains no usable PEM certificates", nil},
		{"PEM without a certificate", writeFile(t, keyOnly), "contains no usable PEM certificates", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := mustRefuse(t, tlsClientConfig(serveTLSOnce(t, serverCfg), tc.bundle))
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to contain %q", err, tc.want)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("error = %v, want errors.Is %v", err, tc.is)
			}
		})
	}
}

// Pins the TLS 1.3 floor when tls_min_version is unset. Without it a downgrade to
// an older protocol is accepted silently.
func TestConnectDefaultsToTLS13Floor(t *testing.T) {
	ca := newTestCA(t, "ca")
	bundle := ca.bundle(t)
	serverCfg := &tls.Config{
		Certificates: []tls.Certificate{ca.server(t, loopback, nil)},
		MaxVersion:   tls.VersionTLS12,
	}

	cfg := tlsClientConfig(serveTLSOnce(t, serverCfg), bundle)
	err := mustRefuse(t, cfg)
	if !strings.Contains(err.Error(), "protocol version") {
		t.Errorf("error = %v, want a protocol version refusal", err)
	}

	cfg.UpstreamHost = serveTLSOnce(t, serverCfg)
	cfg.TLSMinVersion = "1.2"
	mustConnect(t, cfg)
}

// headerOnly yields a length prefix and records any attempt to read past it.
type headerOnly struct {
	header    *bytes.Reader
	readsPast int
}

func (h *headerOnly) Read(p []byte) (int, error) {
	if h.header.Len() > 0 {
		return h.header.Read(p)
	}
	h.readsPast++
	return 0, io.EOF
}

// Pins the frame cap on the read side. Without it four bytes of a corrupt or
// hostile journal make the reader allocate up to 4 GiB.
func TestReadMessageRefusesOversizedFrameBeforeAllocating(t *testing.T) {
	for _, declared := range []uint32{protocol.MaxMessageSize + 1, 64 << 20} {
		prefix := binary.BigEndian.AppendUint32(nil, declared)
		r := &headerOnly{header: bytes.NewReader(prefix)}

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		msg, err := ReadMessage(r)
		runtime.ReadMemStats(&after)

		if msg != nil || err == nil || !strings.Contains(err.Error(), "exceeds limit") {
			t.Fatalf("ReadMessage(declared %d) = %v, %v; want the size-limit refusal", declared, msg, err)
		}
		if r.readsPast != 0 {
			t.Errorf("declared %d: the payload was read before the refusal", declared)
		}
		// Only meaningful for the large case: nothing near the declared size
		// may have been allocated on the way to the refusal.
		if got := after.TotalAlloc - before.TotalAlloc; declared >= 64<<20 && got > 8<<20 {
			t.Errorf("declared %d: %d bytes were allocated before the refusal", declared, got)
		}
	}
}

// Pins which replies count as proof of durability. Accepting an interim commit
// point, a hang-up, an error or an abort lets the caller delete its only copy of
// a session the server never stored.
func TestReadCommitAtLeastAcceptsOnlyACoveringCommitPoint(t *testing.T) {
	const target = 5 * time.Second
	commit := func(sec int64, nsec int32) *pb.ServerMessage {
		return &pb.ServerMessage{Type: &pb.ServerMessage_CommitPoint{
			CommitPoint: &pb.TimeSpec{TvSec: sec, TvNsec: nsec}}}
	}
	errReply := &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: "disk full"}}
	abort := &pb.ServerMessage{Type: &pb.ServerMessage_Abort{Abort: "go away"}}

	for _, tc := range []struct {
		name    string
		replies []*pb.ServerMessage // the server closes after the last one
		want    []error             // nil means success
		text    string
	}{
		{"covering commit after interim ones",
			[]*pb.ServerMessage{commit(1, 0), commit(4, 999_999_999), commit(5, 0)}, nil, ""},
		{"close without any reply", nil, []error{io.EOF}, "before acknowledging"},
		{"interim commits then close",
			[]*pb.ServerMessage{commit(1, 0), commit(4, 999_999_999)}, []error{io.EOF}, "before acknowledging"},
		{"interim commit then error",
			[]*pb.ServerMessage{commit(1, 0), errReply}, []error{ErrUpstreamRejected}, "disk full"},
		{"interim commit then abort",
			[]*pb.ServerMessage{commit(1, 0), abort}, []error{ErrUpstreamRejected}, "(abort): go away"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := serveOnce(t, func(proc protocol.Processor, _ <-chan struct{}) {
				hello(proc)
				for _, m := range tc.replies {
					_ = proc.WriteServerMessage(m)
				}
			})
			cfg := Config{ClientID: "t", UpstreamHost: addr, ConnectTimeout: 2 * time.Second,
				ResponseTimeout: 2 * time.Second}
			proc, err := Connect(t.Context(), cfg)
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			defer func() { _ = proc.Close() }()

			err = ReadCommitAtLeast(t.Context(), proc, cfg, target)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("ReadCommitAtLeast = %v, want nil", err)
				}
				return
			}
			for _, want := range tc.want {
				if !errors.Is(err, want) {
					t.Fatalf("ReadCommitAtLeast = %v, want errors.Is %v", err, want)
				}
			}
			if !strings.Contains(err.Error(), tc.text) {
				t.Errorf("error = %v, want it to contain %q", err, tc.text)
			}
		})
	}
}

// Pins the retry delay ceiling. Without it a long outage pushes the delay (or an
// overflowed, negative one) past what the operator configured.
func TestBackoffNeverExceedsTheCap(t *testing.T) {
	for _, limit := range []time.Duration{0, -time.Second, time.Millisecond, 30 * time.Second, 24 * 365 * time.Hour} {
		effective := limit
		if effective <= 0 {
			effective = DefaultMaxInterval
		}
		for _, attempts := range []int{0, 1, 5, 6, 30, 62, 63, 64, 1000, math.MaxInt} {
			for range 20 { // the delay is jittered
				if got := Backoff(attempts, limit); got <= 0 || got > effective {
					t.Fatalf("Backoff(%d, %v) = %v, want in (0, %v]", attempts, limit, got, effective)
				}
			}
		}
	}
}

// Pins that a backoff wait yields to cancellation. Without it shutdown (and a
// user's logout) stalls for the whole retry delay.
func TestSleepReturnsOnContextCancellation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration // when to cancel; zero cancels before the call
	}{{"already cancelled", 0}, {"cancelled while sleeping", 20 * time.Millisecond}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.delay == 0 {
				cancel()
			} else {
				stop := time.AfterFunc(tc.delay, cancel)
				defer stop.Stop()
			}
			done := make(chan error, 1)
			// Bounded so a regression fails instead of leaking the goroutine.
			go func() { done <- Sleep(ctx, 3*time.Second) }()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("Sleep = %v, want context.Canceled", err)
				}
			case <-time.After(time.Second):
				t.Error("Sleep ignored the cancelled context")
				<-done
			}
		})
	}
}
