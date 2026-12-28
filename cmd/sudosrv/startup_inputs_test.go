// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

// writeKeyPair writes a self-signed certificate and its key into dir.
func writeKeyPair(t *testing.T, dir, name string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certFile = filepath.Join(dir, name+".crt")
	keyFile = filepath.Join(dir, name+".key")
	writeTestFile(t, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeTestFile(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certFile, keyFile
}

// reportOnly runs the application with -validate or -dry-run.
func reportOnly(path string, dryRun bool) error {
	level, validate := "", !dryRun
	return runApplication(&CommandLineFlags{ConfigFile: &path, LogLevel: &level, Validate: &validate, DryRun: &dryRun})
}

func TestValidationFlagsLoadWhatStartupLoads(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeKeyPair(t, dir, "server")
	_, otherKey := writeKeyPair(t, dir, "other")
	missing := filepath.Join(dir, "missing")
	garbage := filepath.Join(dir, "garbage")
	writeTestFile(t, garbage, []byte("not PEM\n"))
	empty := filepath.Join(dir, "empty")
	writeTestFile(t, empty, nil)
	token := filepath.Join(dir, "token")
	writeTestFile(t, token, []byte(testToken+"\n"))
	link := filepath.Join(dir, "link.log")
	if err := os.Symlink(garbage, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	listener := func(cert, key, rest string) string {
		return "server:\n  listen_address_tls: 127.0.0.1:30344\n  tls_cert_file: " + cert +
			"\n  tls_key_file: " + key + "\n" + rest
	}
	checkPeer := func(ca string) string {
		return listener(cert, key, "  tls_check_peer: true\n  tls_cacert_file: "+ca+"\n")
	}
	relay := func(rest string) string {
		return "server:\n  mode: relay\nrelay:\n  upstream_host: logs.example.net:30344\n  use_tls: true\n" + rest
	}
	clientPair := func(cert, key string) string {
		return "  tls_cert_file: " + cert + "\n  tls_key_file: " + key + "\n"
	}
	apiToken := func(token, rest string) string {
		return "api:\n  listen_address: 127.0.0.1:30345\n  auth_token_file: " + token + "\n" + rest
	}
	logfile := func(path string) string {
		return "eventlog:\n  log_type: logfile\nlogfile:\n  path: " + path + "\n"
	}

	tests := []struct {
		name, config, wantErr string
	}{
		{"missing certificate", listener(missing, key, ""), "server.tls_cert_file"},
		{"missing key", listener(cert, missing, ""), "server.tls_cert_file"},
		{"mismatched key pair", listener(cert, otherKey, ""), "private key does not match"},
		{"certificate not PEM", listener(garbage, key, ""), "server.tls_cert_file"},
		{"missing CA bundle", checkPeer(missing), "server.tls_cacert_file"},
		{"unreadable CA bundle", checkPeer(dir), "server.tls_cacert_file"},
		{"CA bundle without certificates", checkPeer(garbage), "no usable PEM certificates"},
		{"relay missing CA bundle", relay("  tls_cacert_file: " + missing + "\n"), "relay.tls_cacert_file"},
		{"relay CA bundle without certificates", relay("  tls_cacert_file: " + garbage + "\n"), "relay.tls_cacert_file"},
		{"relay mismatched client pair", relay(clientPair(cert, otherKey)), "relay.tls_cert_file"},
		{"relay missing client certificate", relay(clientPair(missing, key)), "relay.tls_cert_file"},
		{"relay cache is a file", relay("  relay_cache_directory: " + garbage + "\n"), "not a directory"},
		{"relay cache below a file", relay("  relay_cache_directory: " + garbage + "/cache\n"), "relay.relay_cache_directory"},
		{"API empty token file", apiToken(empty, ""), "is empty"},
		{"API missing token file", apiToken(missing, ""), "api.auth_token_file"},
		{"API mismatched key pair", apiToken(token, "  tls_cert_file: "+cert+"\n  tls_key_file: "+otherKey+"\n"),
			"api.tls_cert_file"},
		{"unknown event log type", "eventlog:\n  log_type: paper\n", "eventlog.log_type"},
		{"unknown event log format", "eventlog:\n  log_format: xml\n", "eventlog.log_format"},
		{"unknown syslog facility", "syslog:\n  facility: nowhere\n", "syslog.facility"},
		{"event logfile in a missing directory", logfile(missing + "/sudo.log"), "logfile.path"},
		{"event logfile below a file", logfile(garbage + "/sudo.log"), "logfile.path"},
		{"event logfile is a directory", logfile(dir), "logfile.path"},
		{"event logfile is a symlink", logfile(link), "logfile.path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			writeTestFile(t, path, []byte(tt.config))
			for _, dryRun := range []bool{false, true} {
				err := reportOnly(path, dryRun)
				if _, ok := errors.AsType[*configError](err); !ok || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("dryRun=%v: runApplication() = %v, want a configuration error containing %q",
						dryRun, err, tt.wantErr)
				}
			}
		})
	}
}

// A configuration using every file the server reads passes, and checking it
// creates nothing.
func TestValidationFlagsAcceptACompleteConfigWithoutCreatingFiles(t *testing.T) {
	dir := t.TempDir()
	cert, key := writeKeyPair(t, dir, "server")
	token := filepath.Join(dir, "token")
	writeTestFile(t, token, []byte(testToken+"\n"))
	cache := filepath.Join(dir, "cache")
	eventLog := filepath.Join(dir, "sudo.log")

	path := filepath.Join(dir, "config.yaml")
	writeTestFile(t, path, []byte("server:\n  mode: relay\n  listen_address_tls: 127.0.0.1:30344\n"+
		"  tls_cert_file: "+cert+"\n  tls_key_file: "+key+"\n  tls_check_peer: true\n  tls_cacert_file: "+cert+"\n"+
		"relay:\n  upstream_host: logs.example.net:30344\n  use_tls: true\n  relay_cache_directory: "+cache+"\n"+
		"api:\n  listen_address: 127.0.0.1:30345\n  auth_token_file: "+token+"\n"+
		"  tls_cert_file: "+cert+"\n  tls_key_file: "+key+"\n"+
		"eventlog:\n  log_type: logfile\nlogfile:\n  path: "+eventLog+"\n"))

	for _, dryRun := range []bool{false, true} {
		if err := reportOnly(path, dryRun); err != nil {
			t.Errorf("dryRun=%v: runApplication() = %v, want nil", dryRun, err)
		}
	}
	for _, created := range []string{cache, eventLog} {
		if _, err := os.Lstat(created); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Lstat(%s) = %v, want it not to exist", created, err)
		}
	}
}

func TestValidationFlagsAcceptShippedConfigs(t *testing.T) {
	for _, path := range []string{"../../packaging/config/sudosrv.yaml", "../../examples/config.yaml"} {
		for _, dryRun := range []bool{false, true} {
			if err := reportOnly(path, dryRun); err != nil {
				t.Errorf("%s dryRun=%v: runApplication() = %v, want nil", path, dryRun, err)
			}
		}
	}
}
