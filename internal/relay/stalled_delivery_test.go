// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// stallsSome is an upstream that keeps repeating one commit point to every
// session whose command says "stall", and acknowledges the others. seen gets
// the command of each session as it starts.
func stallsSome(seen chan<- string) exchange {
	return func(proc protocol.Processor, _ net.Conn) {
		accept, err := proc.ReadClientMessage()
		if err != nil {
			return
		}
		var command string
		for _, info := range accept.GetAcceptMsg().GetInfoMsgs() {
			if info.GetKey() == "command" {
				command = info.GetStrval()
			}
		}
		seen <- command
		if proc.WriteServerMessage(&pb.ServerMessage{Type: &pb.ServerMessage_LogId{LogId: "x"}}) != nil {
			return
		}
		if !strings.Contains(command, "stall") {
			for {
				msg, err := proc.ReadClientMessage()
				if err != nil {
					return
				}
				if msg.GetExitMsg() != nil {
					_ = proc.WriteServerMessage(commitPointMsg(time.Hour))
				}
			}
		}
		go drain(proc) // ends when the connection is closed
		for proc.WriteServerMessage(commitPointMsg(0)) == nil {
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// A delivery that gets nowhere gives up its place, however much the upstream
// goes on saying, and comes back behind the journals not yet tried.
func TestStalledDeliveriesDoNotStarveTheRest(t *testing.T) {
	const stalled, healthy = maxDeliveries, maxDeliveries + 4
	dir := t.TempDir()
	var files []string
	for i := range stalled + healthy {
		command := fmt.Sprintf("/bin/healthy-%d", i)
		if i < stalled {
			command = fmt.Sprintf("/bin/stall-%d", i)
		}
		accept := &pb.ClientMessage{Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: ioAcceptMsg(command)}}
		path := filepath.Join(dir, fmt.Sprintf("00000000-0000-0000-0000-%012d.log", i))
		writeJournal(t, path, accept, secTtyout("x"), exitMsg())
		files = append(files, path)
	}

	seen := make(chan string, 1024)
	cfg := retryingConfig(dir, startExchangeUpstream(t, nil, stallsSome(seen)))
	cfg.ResponseTimeout = 500 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- FlushOrphans(ctx, cfg, files) }()
	t.Cleanup(func() {
		cancel()
		WaitDeliveries()
		<-done
	})

	first := map[string]bool{}
	healthySeen := 0
	for deadline := time.After(20 * time.Second); healthySeen < healthy; {
		select {
		case command := <-seen:
			// The last ones can be dialled side by side with the first retry.
			if first[command] && healthySeen <= healthy-maxDeliveries {
				t.Fatalf("%s was tried again before every journal had been tried once (%d of %d healthy)", command, healthySeen, healthy)
			}
			first[command] = true
			if strings.Contains(command, "healthy") {
				healthySeen++
			}
		case <-deadline:
			t.Fatalf("only %d of %d healthy journals were ever tried", healthySeen, healthy)
		}
	}
}
