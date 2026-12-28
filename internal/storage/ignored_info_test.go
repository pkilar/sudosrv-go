// SPDX-License-Identifier: Apache-2.0
// Filename: internal/storage/ignored_info_test.go
package storage

import (
	"path/filepath"
	"slices"
	"testing"
	"uuid"

	pb "sudosrv/pkg/sudosrv_proto"
)

// An entry that is not recorded is in no path either: an escape whose key has
// no usable value expands as it does for a client that left the key out.
func TestAnIgnoredEntryReachesNoPath(t *testing.T) {
	text := func(value string) func(string) *pb.InfoMessage {
		return func(key string) *pb.InfoMessage { return strInfoMsg(key, value) }
	}
	number := func(key string) *pb.InfoMessage { return numInfoMsg(key, 7) }
	for name, tc := range map[string]struct {
		key    string
		escape string
		info   func(string) *pb.InfoMessage
	}{
		"runuid as text":        {"runuid", "runuid", text("a/../../b")},
		"runuid as dots":        {"runuid", "runuid", text("..")},
		"rungid as text":        {"rungid", "rungid", text("a/../../b")},
		"rungid as dots":        {"rungid", "rungid", text("..")},
		"runuid out of range":   {"runuid", "runuid", func(key string) *pb.InfoMessage { return numInfoMsg(key, -1) }},
		"rungroup as a number":  {"rungroup", "rungroup", number},
		"submitgroup as number": {"submitgroup", "group", number},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := securityConfig(t.TempDir())
			cfg.IologDir = "%{LIVEDIR}/d"
			cfg.IologFile = "f-%{" + tc.escape + "}"
			accept := acceptWith(map[string]string{})
			accept.InfoMsgs = append(slices.DeleteFunc(accept.InfoMsgs, func(m *pb.InfoMessage) bool {
				return m.GetKey() == tc.key
			}), tc.info(tc.key))

			got, err := buildSessionPath(uuid.NewV4(), cfg, accept)
			if err != nil {
				t.Fatalf("buildSessionPath: %v", err)
			}
			if want := filepath.Join(cfg.LogDirectory, "d", "f-"); got != want {
				t.Errorf("path = %q, want %q", got, want)
			}
		})
	}
}
