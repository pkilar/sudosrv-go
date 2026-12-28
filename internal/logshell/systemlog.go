// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/systemlog.go
package logshell

import (
	"io"
	"log/syslog"
)

// SystemLog opens the system log for writing under tag. It is the only way logsh
// reaches syslog: the recorder's alerts, the expiry events and the command log
// all go through it.
//
// It is a variable so that test processes, and every helper process they
// re-execute, can replace it before anything runs. What a test writes reads
// exactly like the alerts and audit records of a recorded host, and must never
// land among them. Nothing else assigns it.
var SystemLog = dialSystemLog

func dialSystemLog(priority syslog.Priority, tag string) (io.WriteCloser, error) {
	w, err := syslog.New(priority, tag)
	if err != nil {
		return nil, err
	}
	return w, nil
}
