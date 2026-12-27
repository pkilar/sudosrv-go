// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"sudosrv/internal/api"
	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	"sudosrv/internal/sessions"
)

// checkStartupInputs loads what the server loads from disk when it starts,
// without binding a port or creating or changing a file, so that -validate and
// -dry-run fail on what startup would fail on. The relay's TLS files are loaded
// too, although the server reads them only when it first delivers a session: by
// then the failure shows as a cache that grows.
func checkStartupInputs(cfg *config.Config) error {
	if cfg.Server.ListenAddressTLS != "" {
		if _, err := tls.LoadX509KeyPair(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile); err != nil {
			return fmt.Errorf("server.tls_cert_file and server.tls_key_file: %w", err)
		}
		if cfg.Server.TLSCheckPeer {
			if err := checkCABundle(cfg.Server.TLSCACertFile); err != nil {
				return fmt.Errorf("server.tls_cacert_file: %w", err)
			}
		}
	}
	if cfg.API.ListenAddress != "" {
		// Reads the token; nothing is bound until Listen.
		if _, err := api.NewServer(cfg.API, sessions.NewRegistry()); err != nil {
			return err
		}
		if cfg.API.TLSCertFile != "" {
			if _, err := tls.LoadX509KeyPair(cfg.API.TLSCertFile, cfg.API.TLSKeyFile); err != nil {
				return fmt.Errorf("api.tls_cert_file and api.tls_key_file: %w", err)
			}
		}
	}
	if cfg.Server.Mode == "relay" {
		if err := checkRelayInputs(cfg); err != nil {
			return err
		}
	}
	if cfg.EventLog.LogType == eventlog.TypeLogfile {
		if err := checkEventLogfile(cfg.LogFile.Path); err != nil {
			return fmt.Errorf("logfile.path: %w", err)
		}
	}
	return nil
}

// checkRelayInputs checks what relay mode needs to spool and deliver.
func checkRelayInputs(cfg *config.Config) error {
	// Startup creates a missing cache directory. Anything else in its place
	// stops it.
	info, err := os.Stat(cfg.Relay.RelayCacheDirectory)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("relay.relay_cache_directory: %w", err)
	case !info.IsDir():
		return fmt.Errorf("relay.relay_cache_directory %s is not a directory", cfg.Relay.RelayCacheDirectory)
	}

	if !cfg.Relay.UseTLS {
		return nil
	}
	if cfg.Relay.TLSCertFile != "" {
		if _, err := tls.LoadX509KeyPair(cfg.Relay.TLSCertFile, cfg.Relay.TLSKeyFile); err != nil {
			return fmt.Errorf("relay.tls_cert_file and relay.tls_key_file: %w", err)
		}
	}
	if err := checkCABundle(cfg.Relay.TLSCACertFile); err != nil {
		return fmt.Errorf("relay.tls_cacert_file: %w", err)
	}
	return nil
}

// checkCABundle requires a named bundle to be readable and to hold at least one
// certificate. An empty path means the system trust store.
func checkCABundle(path string) error {
	if path == "" {
		return nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read CA bundle: %w", err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(pem) {
		return fmt.Errorf("CA bundle %s contains no usable PEM certificates", path)
	}
	return nil
}

// checkEventLogfile checks that the event log can be opened for appending. The
// server creates the file but not its directory, and refuses a symlink.
func checkEventLogfile(path string) error {
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !dir.IsDir() {
		return fmt.Errorf("%s is not a directory", filepath.Dir(path))
	}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case info.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symlink, which the event log does not follow", path)
	case info.IsDir():
		return fmt.Errorf("%s is a directory", path)
	}
	return nil
}
