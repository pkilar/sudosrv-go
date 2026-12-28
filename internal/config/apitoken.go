// SPDX-License-Identifier: Apache-2.0
// Filename: internal/config/apitoken.go
package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	// MinAPITokenLength is the shortest bearer token the management API takes.
	// The token is the only thing between a peer and every active session, and
	// nothing limits how fast it can be guessed.
	MinAPITokenLength = 32
	// maxAPITokenFile bounds what is read as a token.
	maxAPITokenFile = 4096
)

// LoadAPIToken returns the management API's bearer token: the content of
// AuthTokenFile, without surrounding whitespace, or AuthToken. Validate and the
// API server both load it here, so what is checked is what is used.
func LoadAPIToken(cfg APIConfig) (string, error) {
	var token, source string
	switch {
	case cfg.AuthTokenFile != "":
		var err error
		if token, err = readTokenFile(cfg.AuthTokenFile, os.Geteuid()); err != nil {
			return "", err
		}
		source = "api.auth_token_file " + cfg.AuthTokenFile
	case cfg.AuthToken != "":
		token, source = cfg.AuthToken, "api.auth_token" //nolint:gosec // G101: the setting's name, not a credential
	default:
		return "", errors.New("no api.auth_token or api.auth_token_file is configured")
	}
	if len(token) < MinAPITokenLength {
		return "", fmt.Errorf("%s is %d characters long; at least %d are required (for example the output of \"openssl rand -hex 32\")",
			source, len(token), MinAPITokenLength)
	}
	return token, nil
}

// readTokenFile reads the token in path for a process running as euid. The
// path must be absolute and name a regular file, not a symbolic link, that
// only its owner can access and whose owner is root or euid: whoever owns the
// file, or can repoint a link to it, chooses the credential.
//
// Everything is checked on the open file, so the file that was checked is the
// file that is read.
func readTokenFile(path string, euid int) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("api.auth_token_file must be an absolute path, got %q", path)
	}
	// O_NONBLOCK: opening a FIFO must not hang; it is refused below.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return "", fmt.Errorf("api.auth_token_file %s is a symbolic link; name the file itself", path)
	}
	if err != nil {
		return "", fmt.Errorf("api.auth_token_file: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("api.auth_token_file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("api.auth_token_file %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("api.auth_token_file %s has mode 0%o; require 0600 or 0400 (no group/other access)",
			path, info.Mode().Perm())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("api.auth_token_file %s: the owner cannot be determined", path)
	}
	if stat.Uid != 0 && int64(stat.Uid) != int64(euid) {
		return "", fmt.Errorf("api.auth_token_file %s is owned by uid %d; it must be owned by root or by the user "+
			"the server runs as, here uid %d (run -validate as that user)", path, stat.Uid, euid)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxAPITokenFile+1))
	if err != nil {
		return "", fmt.Errorf("api.auth_token_file: %w", err)
	}
	if len(data) > maxAPITokenFile {
		return "", fmt.Errorf("api.auth_token_file %s is larger than %d bytes", path, maxAPITokenFile)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("api.auth_token_file %s is empty", path)
	}
	return token, nil
}
