// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sudosrv/internal/logshell"
	"sudosrv/internal/logsrvclient"
	pb "sudosrv/pkg/sudosrv_proto"
	"testing"
	"time"
)

const (
	loginServerEnv     = "LOGSH_TEST_LOGIN_SERVER"
	trustBundleEnv     = "LOGSH_TEST_TRUST_BUNDLE"
	trustFailOpenEnv   = "LOGSH_TEST_TRUST_FAIL_OPEN"
	trustCommandOutput = "trust-vars="
	loginUnrecordedEnv = "LOGSH_TEST_LOGIN_UNRECORDED"
)

// privateCA is a certificate authority that no host trusts, with a certificate
// for 127.0.0.1 signed by it.
type privateCA struct {
	bundle string // PEM file holding the CA certificate
	server tls.Certificate
}

func newPrivateCA(t *testing.T) privateCA {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	template := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}
	}
	caKey, serverKey := key(), key()
	ca := template(1, "private CA")
	ca.IsCA, ca.BasicConstraintsValid, ca.KeyUsage = true, true, x509.KeyUsageCertSign
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := template(2, "log server")
	leaf.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return privateCA{bundle: bundle, server: tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: serverKey}}
}

// listen accepts TLS connections with the CA's server certificate and reports
// how each handshake ended: nil when the client accepted the certificate.
func (ca privateCA) listen(t *testing.T) (string, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handshakes := make(chan error, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{ca.server}, MinVersion: tls.VersionTLS12})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			handshakes <- server.HandshakeContext(ctx)
			cancel()
			_ = server.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })
	return ln.Addr().String(), handshakes
}

// TestLoginHelper is a login as the user's environment finds it: it runs
// one command through run, against the TLS server it is given.
func TestLoginHelper(t *testing.T) {
	addr := os.Getenv(loginServerEnv)
	if addr == "" {
		t.Skip("helper process")
	}
	cfg := logshell.DefaultConfig()
	cfg.RecordUsers = []string{strconv.Itoa(os.Getuid())}
	if os.Getenv(loginUnrecordedEnv) != "" {
		cfg.RecordUsers = nil
	}
	cfg.Server.LogServers = []string{addr}
	cfg.Server.CABundle = os.Getenv(trustBundleEnv)
	cfg.FailClosed = os.Getenv(trustFailOpenEnv) == ""
	inv := logshell.ParseInvocation([]string{"lbash", "-c",
		`printf '` + trustCommandOutput + `%s|%s' "$SSL_CERT_FILE" "$SSL_CERT_DIR"; ` +
			`printf ' runtime-vars=%s|%s' "$GODEBUG" "$(env | grep -c '^%ODEBUG=')"`})
	os.Exit(recordedLogin(inv, func() (*logshell.Config, error) { return cfg, nil }, logshell.FallbackConfig()))
}

func login(t *testing.T, env ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLoginHelper$")
	cmd.Env = append(os.Environ(), append([]string{"SSH_ORIGINAL_COMMAND=", "SSH_USER_AUTH=",
		"SSH_CONNECTION=", "GORACE=atexit_sleep_ms=0"}, env...)...)
	out, err := cmd.CombinedOutput()
	if _, exited := errors.AsType[*exec.ExitError](err); ctx.Err() != nil || err != nil && !exited {
		t.Fatalf("login: %v %v\n%s", err, ctx.Err(), out)
	}
	return string(out)
}

func handshake(t *testing.T, handshakes <-chan error, out string) error {
	t.Helper()
	select {
	case err := <-handshakes:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("logsh never connected:\n%s", out)
		return nil
	}
}

// The user sets their own environment, so it must not choose which authorities
// logsh believes a log server's certificate from.
func TestUserEnvironmentDoesNotChooseTheTrustStore(t *testing.T) {
	ca := newPrivateCA(t)
	dir := filepath.Dir(ca.bundle)
	for name, env := range map[string][]string{
		"SSL_CERT_FILE":  {"SSL_CERT_FILE=" + ca.bundle},
		"SSL_CERT_DIR":   {"SSL_CERT_DIR=" + dir},
		"both":           {"SSL_CERT_FILE=" + ca.bundle, "SSL_CERT_DIR=" + dir},
		"a list of dirs": {"SSL_CERT_DIR=/nonexistent:" + dir},
	} {
		t.Run(name, func(t *testing.T) {
			addr, handshakes := ca.listen(t)
			out := login(t, append(env, loginServerEnv+"="+addr+"(tls)")...)
			if err := handshake(t, handshakes, out); err == nil {
				t.Errorf("logsh accepted a certificate from an authority the user named:\n%s", out)
			}
		})
	}
}

// The configured bundle is the whole trust store, whatever the environment
// says.
func TestConfiguredBundleIsTheOnlyTrust(t *testing.T) {
	configured, other := newPrivateCA(t), newPrivateCA(t)
	for name, tc := range map[string]struct {
		server  privateCA
		trusted bool
	}{
		"its own authority":         {configured, true},
		"the environment's instead": {other, false},
	} {
		t.Run(name, func(t *testing.T) {
			addr, handshakes := tc.server.listen(t)
			out := login(t, loginServerEnv+"="+addr+"(tls)", trustBundleEnv+"="+configured.bundle,
				"SSL_CERT_FILE="+other.bundle, "SSL_CERT_DIR="+filepath.Dir(other.bundle))
			if err := handshake(t, handshakes, out); (err == nil) != tc.trusted {
				t.Errorf("handshake = %v, want trusted %v:\n%s", err, tc.trusted, out)
			}
		})
	}
}

// A delivery run holds the host's credentials and removes what the server
// takes, so it verifies that server the same way.
func TestDeliveryDoesNotTakeItsTrustFromTheEnvironment(t *testing.T) {
	if asNamespaceRoot(t) {
		return
	}
	ca := newPrivateCA(t)
	addr, handshakes := ca.listen(t)
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool")
	config := filepath.Join(dir, "logsh.yaml")
	record := spoolRecord(t)
	for _, err := range []error{
		os.Mkdir(spool, 0o700),
		os.WriteFile(filepath.Join(spool, "logsh-a.v2.journal"), record, 0o600),
		os.WriteFile(config, []byte("record_users: []\nserver:\n  log_servers: [\""+addr+"(tls)\"]\n"+
			"  journal_directory: "+spool+"\n"), 0o600),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SSL_CERT_FILE", ca.bundle)

	var code int
	out := captureStderr(t, func() {
		code = runAdmin(logshell.ParseInvocation([]string{"logsh", "-config", config, "-deliver-spool"}))
	})
	if err := handshake(t, handshakes, out); err == nil || code != exitGeneral {
		t.Errorf("handshake = %v, exit %d; want the certificate refused and a failed run:\n%s", err, code, out)
	}
}

// spoolRecord is a whole event-only session as a journal holds one.
func spoolRecord(t *testing.T) []byte {
	t.Helper()
	var record bytes.Buffer
	accept := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
		InfoMsgs: []*pb.InfoMessage{{Key: "submituid", Value: &pb.InfoMessage_Numval{Numval: int64(os.Getuid())}}},
	}}}
	if err := logsrvclient.WriteMessage(&record, accept); err != nil {
		t.Fatal(err)
	}
	return record.Bytes()
}

// Only logsh's own trust store ignores the variables: the user's command gets
// them as it always did.
func TestUserCommandKeepsItsTrustVariables(t *testing.T) {
	ca := newPrivateCA(t)
	addr, handshakes := ca.listen(t)
	out := login(t, loginServerEnv+"="+addr+"(tls)", trustFailOpenEnv+"=1",
		"SSL_CERT_FILE="+ca.bundle, "SSL_CERT_DIR=/srv/certs")
	_ = handshake(t, handshakes, out)
	if want := trustCommandOutput + ca.bundle + "|/srv/certs"; !strings.Contains(out, want) {
		t.Errorf("the command did not print %q:\n%s", want, out)
	}
}
