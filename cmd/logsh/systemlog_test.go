// SPDX-License-Identifier: Apache-2.0
package main

import (
	"io"
	"log/syslog"
	"slices"
	"strings"
	"sync"
	"testing"

	"sudosrv/internal/logshell"
)

// testSystemLog stands in for the system log in this test process. TestMain
// installs it before anything runs.
var testSystemLog = &systemLogCollector{}

type systemLogCollector struct {
	mu    sync.Mutex
	lines []string
}

func (c *systemLogCollector) open(_ syslog.Priority, tag string) (io.WriteCloser, error) {
	return &collectedWriter{log: c, tag: tag}, nil
}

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

// What logsh reports from its own entry points stays in the test process.
func TestAlertsOfThisBinaryStayOutOfTheSystemLog(t *testing.T) {
	marker := "systemlog-marker-" + t.TempDir()
	logshell.Alertf(syslog.LOG_DEBUG, "alert %s", marker)
	want := []string{logshell.SyslogTag + ": alert " + marker}
	if got := testSystemLog.matching(marker); !slices.Equal(got, want) {
		t.Errorf("collected %q, want %q", got, want)
	}
}
