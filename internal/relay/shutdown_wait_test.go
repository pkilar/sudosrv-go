// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
)

// WaitDeliveries is what keeps the process from exiting in the middle of a
// delivery: it returns only once the one under way has stopped, with its journal
// back under a name the next start recovers.
func TestWaitDeliveriesWaitsForTheDeliveryUnderWay(t *testing.T) {
	dialling := make(chan struct{})
	release := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// A dial that takes no notice of the cancellation, as a system call in
	// progress takes none.
	ctx = context.WithValue(ctx, dialerKey{}, dialFunc(func(context.Context, *config.RelayConfig) (protocol.Processor, error) {
		close(dialling)
		<-release
		return nil, errors.New("shutting down")
	}))

	j := newParkedJournal(t, ioAccept(), secTtyout("one"), exitMsg())
	content := readBytes(t, j.path)
	cfg := retryingConfig(j.dir, "unused:1")
	recovered := make(chan error, 1)
	go func() { recovered <- RecoverOrphans(ctx, cfg) }()
	select {
	case <-dialling:
	case <-time.After(10 * time.Second):
		t.Fatal("the delivery never started")
	}
	// Under way, the journal has the name of an interrupted flush.
	requireGone(t, j.path)

	cancel()
	waited := make(chan struct{})
	go func() {
		WaitDeliveries()
		close(waited)
	}()
	select {
	case <-waited:
		t.Error("WaitDeliveries returned while a delivery was still running")
	case <-time.After(200 * time.Millisecond):
	}

	close(release)
	select {
	case <-waited:
	case <-time.After(10 * time.Second):
		t.Fatal("WaitDeliveries did not return once the delivery had stopped")
	}
	if got := readBytes(t, j.path); !bytes.Equal(got, content) {
		t.Errorf("journal = %d bytes, want %d unchanged", len(got), len(content))
	}
	requireGone(t, j.path+FlushingSuffix)
	if err := <-recovered; err == nil {
		t.Error("RecoverOrphans = nil, want the delivery's failure")
	}
}
