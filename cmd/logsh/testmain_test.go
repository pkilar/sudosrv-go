// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"
	"sudosrv/internal/logshell"
	"syscall"
	"testing"
)

// TestMain lets a session test that hands survivors to the detached expiry
// supervisor re-execute this test binary (/proc/self/exe) as that supervisor,
// instead of the binary re-running the whole suite.
func TestMain(m *testing.M) {
	// Before anything else, so that neither the tests nor the helper processes
	// they re-execute write to the machine's system log.
	logshell.SystemLog = testSystemLog.open
	// The spools tests journal into are their temporary directories, which a
	// permissive umask would leave untrusted.
	syscall.Umask(0o022)
	if len(os.Args) > 1 && os.Args[1] == logshell.ExpirySupervisorArg {
		os.Exit(logshell.RunExpirySupervisor(os.Args[2:]))
	}
	os.Exit(m.Run())
}
