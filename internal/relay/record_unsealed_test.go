// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"context"
	"os"
	"testing"
	"uuid"
)

// The log line that names who sent a record needs its log_id, so a record that
// was written but not made durable is still returned with the error.
func TestForwardRecordNamesAnUnsealedRecord(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory whatever its mode")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir := t.TempDir()
	// The journal can be written, but the directory cannot be opened to make
	// its name durable.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	defer func() {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Errorf("chmod: %v", err)
		}
	}()
	s, err := ForwardRecord(ctx, uuid.NewV4(), rejectRecord(), recordConfig(freeAddrNoListener(t), dir, -1))
	if err == nil {
		t.Fatal("ForwardRecord reported a record durable that it could not make so")
	}
	if s == nil {
		t.Fatalf("no record returned with %v", err)
	}
	if s.LogID() == "" {
		t.Error("the record has no log_id")
	}
	cancel()
	s.Wait()
}
