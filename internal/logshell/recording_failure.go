// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/recording_failure.go
package logshell

import (
	"errors"
	"io"
	"log/syslog"
	"os"
	"sync"
	"time"
)

// A session does not outlive its record unnoticed. The first thing that cannot
// be recorded is acted on as soon as it is known: under fail_closed the session
// is killed and nothing more passes between it and the user, under fail_open it
// carries on and both the operator and the user are told, once.
//
// For that to hold, under fail_closed a record is confirmed written before the
// bytes it covers are passed on, in either direction (see Recorder.send).

// noticeTimeout bounds how long telling the user something may take.
const noticeTimeout = time.Second

// recordingAlert raises the local alert. Syslog only: the terminal is told
// separately, by tellUser, which cannot block or kill the recorder. A variable
// so that tests can count the alerts.
var recordingAlert = func(message string) { expiryAuditf(syslog.LOG_CRIT, "%s", message) }

var errNotRecording = errors.New("input withheld: the session is no longer being recorded")

// guardRecording watches rec until the returned function is called, which also
// deals with a failure that has not been yet.
func guardRecording(rec *Recorder, cfg *Config, hung *hangup, beacon *recorderBeacon, user io.Writer) (stop func()) {
	failed := rec.Failed()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		select {
		case <-failed:
		case <-done:
			select {
			case <-failed:
			default:
				return
			}
		}
		// First, so that nothing started from here on takes this recorder's
		// word that the session is being recorded.
		beacon.close()

		message := "session recording failed; this session continues and is NOT being recorded: " + rec.Err().Error()
		if cfg.FailClosed {
			hung.killNow()
			message = "session recording failed, ending the session: " + rec.Err().Error()
		}
		recordingAlert(message)
		tellUser(user, "\r\nlogsh: "+Printable(message)+"\r\n")
		rec.markReported()
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			wg.Wait()
		})
	}
}

// tellUser writes message to the user, giving up if they are not reading. It
// goes round the output relay, which may itself be blocked on them.
func tellUser(user io.Writer, message string) {
	var owned []*os.File
	if f, ok := user.(*os.File); ok {
		out, err := interruptibleOutput(f, false, &owned)
		if err != nil {
			return // The alert has been raised.
		}
		user = out
	}
	// Some descriptors can only be written to blocking, so the wait is bounded
	// here and not by the write.
	written := make(chan struct{})
	go func() {
		defer close(written)
		// Best effort, like every notice.
		_, _ = io.WriteString(user, message)
	}()
	select {
	case <-written:
	case <-time.After(noticeTimeout):
	}
	closeAll(owned) // ends a write still waiting, where that is possible
}

// cutOff reports that nothing more may pass between the session and the user.
func (r *Recorder) cutOff() bool {
	return r.cfg != nil && r.cfg.FailClosed && r.Err() != nil
}

// recordedOnly passes input on to w for as long as it may: under fail_closed,
// nothing reaches the shell once the session can no longer be recorded.
func recordedOnly(w io.Writer, rec *Recorder) io.Writer {
	return guardedInput{w: w, rec: rec}
}

type guardedInput struct {
	w   io.Writer
	rec *Recorder
}

func (g guardedInput) Write(p []byte) (int, error) {
	if g.rec.cutOff() {
		return 0, errNotRecording
	}
	return g.w.Write(p)
}

// shownOnly is recordedOnly for output: what the session writes once it is cut
// off is read, so that nothing blocks on it, and discarded.
func shownOnly(w io.Writer, rec *Recorder) io.Writer {
	return guardedOutput{w: w, rec: rec}
}

type guardedOutput struct {
	w   io.Writer
	rec *Recorder
}

func (g guardedOutput) Write(p []byte) (int, error) {
	if g.rec.cutOff() {
		return len(p), nil
	}
	return g.w.Write(p)
}
