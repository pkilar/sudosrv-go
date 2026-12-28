// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/main_test.go

package logshell

import (
	"os"
	"syscall"
	"testing"

	"go.uber.org/goleak"
)

// TestMain checks for leaked goroutines, matching the convention in the other
// packages here.
//
// It is worth more than usual in this one. relayInput deliberately runs forever
// on its own goroutine -- a read on the user's terminal blocks until they type,
// so waiting for it would leave a session hanging after the shell had already
// exited. In production that goroutine dies with the process moments later, but
// a test that failed to close its end of the pty would accumulate one per run,
// and goleak is what says so.
func TestMain(m *testing.M) {
	// Before anything else, so that neither the tests nor the helper processes
	// they re-execute write to the machine's system log.
	SystemLog = testSystemLog.open
	// The spools tests journal into are their temporary directories, which a
	// permissive umask would leave untrusted.
	syscall.Umask(0o022)
	// A test that hands survivors of a session to the detached expiry supervisor
	// re-executes THIS binary (/proc/self/exe) with the supervisor's arguments.
	// Run the supervisor, not the whole test suite again.
	if len(os.Args) > 1 && os.Args[1] == ExpirySupervisorArg {
		os.Exit(RunExpirySupervisor(os.Args[2:]))
	}
	goleak.VerifyTestMain(m)
}
