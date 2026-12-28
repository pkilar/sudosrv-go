// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/tracing_linux.go
//go:build linux

package logshell

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// DenyTracing clears this process's dumpable flag, so that another process of
// the same user can neither trace it nor open its memory, environment or
// descriptors through /proc, and it leaves no core file.
//
// This raises the cost of tampering with a recorder; it is no boundary. The
// recorder still runs as the user it records, who can kill or stop it and can
// change the files it writes. A process that already holds CAP_SYS_PTRACE, root
// in particular, is not held off. Running another program sets the flag again,
// which is why what logsh starts stays traceable and why a logsh that executes
// itself has to call this again.
func DenyTracing() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("clear the dumpable flag: %w", err)
	}
	return nil
}
