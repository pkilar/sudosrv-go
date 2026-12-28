// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/sudo_sendlog_commit_test.go

package connection

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// shutDownOnCommit shuts the server down right after its first commit_point.
type shutDownOnCommit struct {
	protocol.Processor
	shutDown func()
}

func (p *shutDownOnCommit) WriteServerMessageContext(ctx context.Context, msg *pb.ServerMessage) error {
	err := p.Processor.WriteServerMessageContext(ctx, msg)
	if msg.GetCommitPoint() != nil {
		p.shutDown()
	}
	return err
}

// sudo's own client takes a commit_point that covers its whole session as the
// end of it. However soon after one the server is shut down, a client that
// reports success has had its exit stored.
func TestSudoSendlogSucceedsOnlyWithItsExitStored(t *testing.T) {
	sendlog, err := exec.LookPath("sudo_sendlog")
	if err != nil {
		t.Skip("sudo_sendlog is not installed")
	}
	// A session of one record, as sudo stores it.
	source := t.TempDir()
	for name, content := range map[string]string{
		"log.json": `{
  "submituser": "alice", "submithost": "h1", "runuser": "root", "command": "/bin/ls", "runargv": ["ls"],
  "lines":24,"columns":80,"submitcwd":"/tmp","ttyname":"/dev/pts/0",
  "timestamp": {
    "seconds": 1700000000,
    "nanoseconds": 0
  }
}
`,
		"timing": "4 0.100000 3\n",
		"ttyout": "ok\n",
	} {
		if err := os.WriteFile(filepath.Join(source, name), []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	for mode, newConfig := range commitModes() {
		t.Run(mode, func(t *testing.T) {
			for range 10 {
				sendLogOnce(t, sendlog, source, newConfig(t))
			}
		})
	}
}

func sendLogOnce(t *testing.T, sendlog, source string, cfg *config.Config) {
	t.Helper()
	cfg.Server.ServerID = "test" // the client requires one
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	ctx, shutDown := context.WithCancel(t.Context())
	defer shutDown()
	var served sync.WaitGroup
	served.Go(func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		handler := NewHandlerWithContext(ctx, conn, cfg, nil)
		// Short enough that a commit_point sent with the record would be out
		// long before the exit is read, and long enough that no lagging one is.
		handler.commitInterval = time.Second
		handler.processor = &shutDownOnCommit{Processor: handler.processor, shutDown: shutDown}
		handler.Handle()
	})
	defer served.Wait()
	// Runs before the wait, for a client that never connected.
	defer func() { _ = listener.Close() }()

	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	runCtx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	output, err := exec.CommandContext(runCtx, sendlog, "-h", host, "-p", port, source).CombinedOutput()
	if err != nil {
		t.Fatalf("sudo_sendlog: %v: %s", err, output)
	}
	shutDown()
	served.Wait()

	stored := false
	if cfg.Server.Mode == "relay" {
		for _, msg := range journalled(t, cfg.Relay.RelayCacheDirectory) {
			stored = stored || msg.GetExitMsg() != nil
		}
	} else {
		for path, content := range storedFiles(t, cfg.LocalStorage.LogDirectory) {
			stored = stored || filepath.Base(path) == "log.json" && strings.Contains(content, `"exit_value"`)
		}
	}
	if !stored {
		t.Error("sudo_sendlog exited 0 for a session whose exit is not stored")
	}
}
