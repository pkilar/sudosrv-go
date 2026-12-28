// SPDX-License-Identifier: Apache-2.0
// Filename: internal/config/apitoken_test.go
package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func tokenFileWith(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "api.token")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return path
}

func TestLoadAPITokenSources(t *testing.T) {
	got, err := LoadAPIToken(APIConfig{AuthTokenFile: tokenFileWith(t, "  "+testToken+"\n")})
	if err != nil || got != testToken {
		t.Errorf("from a file: %q, %v; want the trimmed token", got, err)
	}
	got, err = LoadAPIToken(APIConfig{AuthToken: testToken})
	if err != nil || got != testToken {
		t.Errorf("inline: %q, %v; want the token", got, err)
	}
	other := strings.Repeat("f", MinAPITokenLength)
	got, err = LoadAPIToken(APIConfig{AuthTokenFile: tokenFileWith(t, other), AuthToken: testToken})
	if err != nil || got != other {
		t.Errorf("both set: %q, %v; want the file's", got, err)
	}
	if _, err := LoadAPIToken(APIConfig{}); err == nil {
		t.Error("no token configured: want an error")
	}
}

// A token shorter than the minimum is refused wherever it comes from, and the
// error does not repeat it.
func TestAPITokenMinimumLength(t *testing.T) {
	short := strings.Repeat("s", MinAPITokenLength-1)
	for name, cfg := range map[string]APIConfig{
		"inline":            {AuthToken: short},
		"file":              {AuthTokenFile: tokenFileWith(t, short)},
		"file, padded":      {AuthTokenFile: tokenFileWith(t, "    "+short+"    \n")},
		"short file wins":   {AuthTokenFile: tokenFileWith(t, short), AuthToken: testToken},
		"empty file":        {AuthTokenFile: tokenFileWith(t, " \n")},
		"one character":     {AuthToken: "x"},
		"oversized file":    {AuthTokenFile: tokenFileWith(t, strings.Repeat("a", maxAPITokenFile+1))},
		"nothing but blank": {AuthTokenFile: tokenFileWith(t, "")},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.ListenAddress = "127.0.0.1:30345"
			c := defaultConfig()
			c.API = cfg
			err := Validate(c)
			if err == nil || !strings.Contains(err.Error(), "api.auth_token") {
				t.Fatalf("Validate() = %v, want the token refused", err)
			}
			if strings.Contains(err.Error(), short) {
				t.Errorf("the error repeats the token: %v", err)
			}
		})
	}
	c := defaultConfig()
	c.API = APIConfig{ListenAddress: "127.0.0.1:30345", AuthToken: strings.Repeat("s", MinAPITokenLength)}
	if err := Validate(c); err != nil {
		t.Errorf("a token of exactly the minimum length: Validate() = %v", err)
	}
}

// A link is refused at the final component only; a directory reached through
// one is how secret mounts and /var/run are laid out.
func TestAPITokenFileSymlinks(t *testing.T) {
	target := tokenFileWith(t, testToken)

	link := filepath.Join(t.TempDir(), "token-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	dangling := filepath.Join(t.TempDir(), "dangling")
	if err := os.Symlink(filepath.Join(t.TempDir(), "absent"), dangling); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	for name, path := range map[string]string{"to a private file": link, "dangling": dangling} {
		c := defaultConfig()
		c.API = APIConfig{ListenAddress: "127.0.0.1:30345", AuthTokenFile: path}
		err := Validate(c)
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Errorf("link %s: Validate() = %v, want a refusal naming the symbolic link", name, err)
		}
	}

	dirLink := filepath.Join(t.TempDir(), "dir-link")
	if err := os.Symlink(filepath.Dir(target), dirLink); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	got, err := LoadAPIToken(APIConfig{AuthTokenFile: filepath.Join(dirLink, filepath.Base(target))})
	if err != nil || got != testToken {
		t.Errorf("through a linked directory: %q, %v; want the token", got, err)
	}
}

// The file must belong to root or to the user the server runs as. Another
// user's file is simulated by running "as" a different user.
func TestAPITokenFileOwner(t *testing.T) {
	path := tokenFileWith(t, testToken)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("Stat: no owner in %T", info.Sys())
	}
	owner := int(stat.Uid)

	if got, err := readTokenFile(path, owner); err != nil || got != testToken {
		t.Errorf("own file: %q, %v; want the token", got, err)
	}
	for _, euid := range []int{owner + 1, 0} {
		if euid == owner {
			continue
		}
		got, err := readTokenFile(path, euid)
		if owner == 0 {
			// Root's file is acceptable to anyone who can open it.
			if err != nil {
				t.Errorf("root's file, as uid %d: %v", euid, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "owned by uid") || got != "" {
			t.Errorf("uid %d's file, as uid %d: %q, %v; want a refusal naming the owner", owner, euid, got, err)
		}
	}
}

// Opening a FIFO must neither hang nor pass.
func TestAPITokenFileFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	_, err := LoadAPIToken(APIConfig{AuthTokenFile: path})
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("LoadAPIToken(FIFO) = %v, want it refused as not a regular file", err)
	}
}

// Plaintext HTTP off loopback puts the bearer token on the network, so it has
// to be asked for.
func TestAPIPlaintextNeedsLoopback(t *testing.T) {
	for _, tc := range []struct {
		address    string
		tls, allow bool
		wantErr    bool
	}{
		{address: "127.0.0.1:30345"},
		{address: "[::1]:30345"},
		{address: "localhost:30345"},
		{address: "0.0.0.0:30345", wantErr: true},
		{address: "[::]:30345", wantErr: true},
		{address: ":30345", wantErr: true},
		{address: "192.0.2.7:30345", wantErr: true},
		{address: "logs.example.com:30345", wantErr: true},
		{address: "0.0.0.0:30345", tls: true},
		{address: "0.0.0.0:30345", allow: true},
	} {
		c := defaultConfig()
		c.API = APIConfig{ListenAddress: tc.address, AuthToken: testToken, AllowPlaintextNonLoopback: tc.allow}
		if tc.tls {
			c.API.TLSCertFile, c.API.TLSKeyFile = "/etc/sudosrv/api.crt", "/etc/sudosrv/api.key"
		}
		err := Validate(c)
		if tc.wantErr != (err != nil && strings.Contains(err.Error(), "allow_plaintext_non_loopback")) {
			t.Errorf("Validate(%s, tls=%v, allow=%v) = %v, want refusal: %v", tc.address, tc.tls, tc.allow, err, tc.wantErr)
		}
	}
}

func TestAPIPlaintextSettingLoads(t *testing.T) {
	cfg := loadServerYAML(t, "api:\n  listen_address: \"0.0.0.0:30345\"\n  auth_token: \""+testToken+
		"\"\n  allow_plaintext_non_loopback: true\n")
	if !cfg.API.AllowPlaintextNonLoopback {
		t.Error("allow_plaintext_non_loopback was not read from the file")
	}
	if err := Validate(cfg); err != nil {
		t.Errorf("Validate() = %v", err)
	}
}
