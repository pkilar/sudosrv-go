// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/systemlog_test.go
package logshell

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/syslog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// testSystemLog stands in for the system log in this test process. TestMain
// installs it before anything runs.
var testSystemLog = &systemLogCollector{}

// systemLogCollector keeps what would have gone to the system log, as
// "tag: message" lines.
type systemLogCollector struct {
	mu    sync.Mutex
	lines []string
}

func (c *systemLogCollector) open(_ syslog.Priority, tag string) (io.WriteCloser, error) {
	return &collectedWriter{log: c, tag: tag}, nil
}

// matching returns the lines containing substr.
func (c *systemLogCollector) matching(substr string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(c.lines), func(l string) bool {
		return !strings.Contains(l, substr)
	})
}

type collectedWriter struct {
	log *systemLogCollector
	tag string
}

func (w *collectedWriter) Write(p []byte) (int, error) {
	w.log.mu.Lock()
	defer w.log.mu.Unlock()
	w.log.lines = append(w.log.lines, w.tag+": "+string(p))
	return len(p), nil
}

func (w *collectedWriter) Close() error { return nil }

func TestEveryWayToTheSystemLogIsReplacedInTests(t *testing.T) {
	marker := "systemlog-marker-" + t.TempDir()

	Alertf(syslog.LOG_DEBUG, "alert %s", marker)
	expiryAuditf(syslog.LOG_DEBUG, "expiry %s", marker)
	cfg := DefaultConfig()
	cfg.CommandLog.Enabled = true
	cmdLog, err := OpenCommandLog(cfg)
	if err != nil {
		t.Fatalf("OpenCommandLog: %v", err)
	}
	cmdLog.Start("", marker)
	if err := cmdLog.Close(); err != nil {
		t.Fatalf("closing the command log: %v", err)
	}

	got := testSystemLog.matching(marker)
	for _, want := range []string{
		SyslogTag + ": alert " + marker,
		SyslogTag + ": expiry " + marker,
	} {
		if !slices.Contains(got, want) {
			t.Errorf("collected %q, want %q among them", got, want)
		}
	}
	if !slices.ContainsFunc(got, func(l string) bool {
		return strings.HasPrefix(l, CommandLogSyslogTag+": ") && strings.Contains(l, "EVENT=start")
	}) {
		t.Errorf("collected %q, want the command log's opening record", got)
	}
}

// A helper process is this binary run again, and must be as quiet as its parent.
func TestHelperProcessesAreKeptOffTheSystemLog(t *testing.T) {
	const marker = "LOGSH_TEST_SYSTEM_LOG_HELPER"
	if os.Getenv(marker) == "1" {
		if reflect.ValueOf(SystemLog).Pointer() == reflect.ValueOf(dialSystemLog).Pointer() {
			t.Fatal("this helper process writes to the real system log")
		}
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), marker+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("helper: %v\n%s", err, out)
	}
}

// Replacing SystemLog quietens a test process only while nothing opens the
// system log any other way.
func TestSystemLogIsOpenedInOnePlace(t *testing.T) {
	var opened []string
	for _, dir := range []string{".", "../../cmd/logsh"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("listing %s: %d files, %v", dir, len(files), err)
		}
		for _, name := range files {
			file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					pkg, ok := n.X.(*ast.Ident)
					if ok && pkg.Name == "syslog" && slices.Contains([]string{"New", "Dial", "NewLogger"}, n.Sel.Name) {
						opened = append(opened, filepath.Base(name)+": syslog."+n.Sel.Name)
					}
				case *ast.BasicLit:
					if s, err := strconv.Unquote(n.Value); err == nil && (s == "/dev/"+"log" || s == "log"+"ger") {
						opened = append(opened, filepath.Base(name)+": "+s)
					}
				}
				return true
			})
		}
	}
	if want := []string{"systemlog.go: syslog.New"}; !slices.Equal(opened, want) {
		t.Errorf("the system log is opened by %q, want only %q", opened, want)
	}
}
