// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"sudosrv/internal/api"
	"sudosrv/internal/config"
	"sudosrv/internal/eventlog"
	"sudosrv/internal/relay"
	"sudosrv/internal/sessions"
)

// The mode bits of access(2), which package syscall does not name.
const (
	accessSearch = 0x1
	accessWrite  = 0x2
)

// checkStartupInputs checks what the server needs when it starts, without
// binding a port or creating or changing a file, so that -validate and -dry-run
// fail on what startup would fail on. What only binding can tell, such as a port
// already in use, is not covered. Permissions are checked for the user running
// this. The relay's TLS files are loaded too, although the server reads them
// only when it first delivers a session: by then the failure shows as a cache
// that grows.
func checkStartupInputs(cfg *config.Config) error {
	for _, l := range []struct{ key, addr string }{
		{"server.listen_address", cfg.Server.ListenAddress},
		{"server.listen_address_tls", cfg.Server.ListenAddressTLS},
		{"api.listen_address", cfg.API.ListenAddress},
	} {
		if l.addr == "" {
			continue
		}
		// Looks the host up, as listening on it does.
		if _, err := net.ResolveTCPAddr("tcp", l.addr); err != nil {
			return fmt.Errorf("%s %q: %w", l.key, l.addr, err)
		}
	}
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
	if cfg.Relay.UseTLS {
		if cfg.Relay.TLSCertFile != "" {
			if _, err := tls.LoadX509KeyPair(cfg.Relay.TLSCertFile, cfg.Relay.TLSKeyFile); err != nil {
				return fmt.Errorf("relay.tls_cert_file and relay.tls_key_file: %w", err)
			}
		}
		if err := checkCABundle(cfg.Relay.TLSCACertFile); err != nil {
			return fmt.Errorf("relay.tls_cacert_file: %w", err)
		}
	}
	if err := checkCacheDirectory(cfg.Relay.RelayCacheDirectory); err != nil {
		return fmt.Errorf("relay.relay_cache_directory: %w", err)
	}
	if err := checkCacheRename(cfg.Relay.RelayCacheDirectory); err != nil {
		return fmt.Errorf("relay.relay_cache_directory: %w", err)
	}
	return nil
}

// probeCacheRename is a variable so that a test can stand in for a filesystem
// with neither kind of rename.
var probeCacheRename = relay.CheckNoReplaceRename

// checkCacheRename tries in the relay cache directory the rename that startup
// requires of it. A directory not made yet is left to startup, as is one that
// whoever runs this may not write to, which checkCacheDirectory has judged.
func checkCacheRename(path string) error {
	err := probeCacheRename(path)
	switch {
	case errors.Is(err, relay.ErrNoReplaceRename):
		return err
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EROFS):
		return nil
	}
	return err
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

// checkCacheDirectory checks that startup can create the relay cache directory,
// or make it its own if it exists.
func checkCacheDirectory(path string) error {
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// Created with whatever parents are missing, so the nearest one there is
		// has to take a new directory.
		for dir := filepath.Clean(path); ; dir = filepath.Dir(dir) {
			// Lstat: a link that leads nowhere is in the way, not missing.
			_, err := os.Lstat(dir)
			switch {
			case errors.Is(err, fs.ErrNotExist):
			case err != nil:
				return err
			default:
				return checkWritableDirectory(dir)
			}
		}
	case err != nil:
		return err
	case !info.IsDir():
		return fmt.Errorf("%s is not a directory", path)
	}
	// Startup sets its mode, which only its owner and root may do. A mode that
	// keeps the owner out is no obstacle for that reason.
	if st, ok := info.Sys().(*syscall.Stat_t); ok && os.Geteuid() != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not by uid %d which is running this", path, st.Uid, os.Geteuid())
	}
	if err := syscall.Access(path, accessWrite); errors.Is(err, syscall.EROFS) {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// checkWritableDirectory checks that a file can be created in dir.
func checkWritableDirectory(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if err := syscall.Access(dir, accessWrite|accessSearch); err != nil {
		return fmt.Errorf("directory %s is not writable: %w", dir, err)
	}
	return nil
}

// checkEventLogfile checks that the event log can be opened for appending. The
// server creates the file but not its directory, and accepts only a regular
// file, not a symlink to one. Nothing is opened: opening some of what it refuses
// blocks.
func checkEventLogfile(path string) error {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return checkWritableDirectory(filepath.Dir(path))
	case err != nil:
		return err
	case info.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symlink, which the event log does not follow", path)
	case !info.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", path)
	}
	if err := syscall.Access(path, accessWrite); err != nil {
		return fmt.Errorf("%s is not writable: %w", path, err)
	}
	return nil
}

// validationSummary is what -validate prints for a configuration that passed.
func validationSummary(configPath string, euid int) string {
	summary := fmt.Sprintf("Configuration file %s is valid", configPath)
	if euid == 0 {
		summary += "\nChecked as root, which does not show that the service user can read " +
			"or write the configured paths: run -validate as that user."
	}
	return summary
}
