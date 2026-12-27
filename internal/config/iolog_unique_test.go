// SPDX-License-Identifier: Apache-2.0
// Filename: internal/config/iolog_unique_test.go

package config

import "testing"

func TestUniqueSessionDirs(t *testing.T) {
	for _, tc := range []struct {
		dir, file string
		want      bool
	}{
		{"", "", true},
		{"/var/log/io", "", true},
		{"", "%{user}", true},
		{"/var/log/io", "%{seq}", true},
		{"/var/log/io/%{seq}", "log", true},
		{"/var/log/io", "%{user}-%{rand}", true},
		{"/var/log/io/%{rand}", "%{command}", true},
		{"/var/log/io", "%{command}.XXXXXX", true},
		{"/var/log/io", "XXXXXX/", true},
		{"/var/log/io", "%%%{seq}", true},
		{"/var/log/io", "%{nope%{seq}", true},
		{"/var/log/io", "%{user}", false},
		{"/var/log/io/%{hostname}", "%{command}-%{epoch}-%H%M%S", false},
		{"/var/log/io", "%%{seq}", false},
		{"/var/log/io", "%{sequence}", false},
		{"/var/log/io", "{seq}", false},
		{"/var/log/io/XXXXXX", "log", false},
		{"/var/log/io", "XXXXX", false},
		{"/var/log/io", "XXXXXX.log", false},
	} {
		cfg := LocalStorageConfig{IologDir: tc.dir, IologFile: tc.file}
		if got := cfg.UniqueSessionDirs(); got != tc.want {
			t.Errorf("UniqueSessionDirs(dir=%q, file=%q) = %v, want %v", tc.dir, tc.file, got, tc.want)
		}
	}
}
