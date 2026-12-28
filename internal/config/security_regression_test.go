// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// apiConfigWithTokenFile is a config that is valid apart from whatever is wrong
// with the token file.
func apiConfigWithTokenFile(path string) *Config {
	c := defaultConfig()
	c.API.ListenAddress = "127.0.0.1:30345"
	c.API.AuthTokenFile = path
	return c
}

// Pins that auth_token_file must resolve to a regular file. A directory or FIFO
// passes the mode check, and a FIFO would hang startup or feed the token from
// whoever writes to it.
func TestValidate_AuthTokenFileMustBeRegular(t *testing.T) {
	t.Parallel()
	if err := Validate(apiConfigWithTokenFile(writeTokenFile(t, 0600))); err != nil {
		t.Fatalf("control: a 0600 regular token file was rejected: %v", err)
	}

	dir := t.TempDir()
	private := filepath.Join(dir, "private-dir")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	link := filepath.Join(dir, "link-to-dir")
	if err := os.Symlink(private, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	for name, tc := range map[string]struct{ path, want string }{
		"Directory":          {private, "is not a regular file"},
		"FIFO":               {fifo, "is not a regular file"},
		"SymlinkToDirectory": {link, "is a symbolic link"},
	} {
		t.Run(name, func(t *testing.T) {
			err := Validate(apiConfigWithTokenFile(tc.path))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}
}

// Pins that every group and other bit is refused, not just the read bits. A
// writable token file lets another local user choose the API credential.
func TestValidate_AuthTokenFileRejectsAnyGroupOrOtherAccess(t *testing.T) {
	t.Parallel()
	for _, mode := range []os.FileMode{0640, 0620, 0610, 0604, 0602, 0601} {
		t.Run(fmt.Sprintf("%04o", mode), func(t *testing.T) {
			t.Parallel()
			path := writeTokenFile(t, mode)
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(path, link); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			err := Validate(apiConfigWithTokenFile(path))
			if err == nil || !strings.Contains(err.Error(), "no group/other access") {
				t.Errorf("Validate() = %v, want a group/other access refusal", err)
			}
			// A link must not launder the target's mode. Which refusal it gets
			// is left open, so that refusing links outright stays possible.
			err = Validate(apiConfigWithTokenFile(link))
			if err == nil || !strings.Contains(err.Error(), "api.auth_token_file") {
				t.Errorf("Validate(symlink) = %v, want an auth_token_file refusal", err)
			}
		})
	}
}

// loadLocalStorage runs a local_storage section through the same load and
// validate path the daemon uses.
func loadLocalStorage(t *testing.T, keys string) error {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := fmt.Sprintf("local_storage:\n  log_directory: %q\n%s", filepath.Join(dir, "logs"), keys)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return Validate(cfg)
}

// Pins that the EFFECTIVE modes are checked, including those derived from
// iolog_mode. Checking only the deprecated override keys would let iolog_mode
// publish transcripts to every local user.
func TestValidate_RejectsUnsafeEffectiveModes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, keys, wantErr string
	}{
		{"ControlDefault", "", ""},
		{"ControlGroupRead", "  iolog_mode: 0640\n", ""},
		{"IologModeWorldReadable", "  iolog_mode: 0604\n", "is world-readable"},
		{"IologModeWorldWritable", "  iolog_mode: 0602\n", "is world-writable"},
		{"IologModeWorldReadWrite", "  iolog_mode: 0666\n", "is world-writable"},
		{"FileOverrideWorldReadable", "  file_permissions: 0604\n", "is world-readable"},
		{"FileOverrideWorldWritable", "  file_permissions: 0602\n", "effective file mode 0602 is world-writable"},
		{"DirOverrideWorldWritable", "  dir_permissions: 0702\n", "effective directory mode 0702 is world-writable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := loadLocalStorage(t, tt.keys)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("Validate() = %v, want nil", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("Validate() = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// Pins that a repeated key is a load error. If the last one won silently, a
// stray "tls_check_peer: false" further down would switch a protection off
// while the line above still reads as enabled.
func TestLoadConfigRejectsDuplicateKeys(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, content, key string }{
		{"KeyInSection", "server:\n  tls_check_peer: true\n  tls_check_peer: false\n", "tls_check_peer"},
		{"Section", "server:\n  mode: \"local\"\nserver:\n  mode: \"relay\"\n", "server"},
		{"KeyInNestedSection", "local_storage:\n  password_filter: true\n  password_filter: false\n", "password_filter"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tt.content), 0600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			_, err := LoadConfig(path)
			want := fmt.Sprintf("mapping key %q already defined", tt.key)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("LoadConfig() = %v, want %q", err, want)
			}
		})
	}
}
