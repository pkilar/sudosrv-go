// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/signals.go
package server

import (
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Signals receives the process signals Wait acts on. It is separate from Server
// so that they can be caught before anything is opened: an unhandled SIGHUP
// kills the process, and SIGHUP is what logrotate and "systemctl reload" send
// without asking whether startup has finished.
//
// Termination has a channel of its own, so that no number of SIGHUPs can
// displace it. SIGHUPs coalesce into at most one pending reload, which waits
// until Wait is called.
type Signals struct {
	reload chan os.Signal // SIGHUP
	stop   chan os.Signal // SIGINT and SIGTERM
}

// NewSignals returns a Signals that catches nothing yet.
func NewSignals() *Signals {
	// signal.Notify drops what a full channel cannot take. One pending signal
	// of each kind is all that means anything.
	return &Signals{reload: make(chan os.Signal, 1), stop: make(chan os.Signal, 1)}
}

// CatchReload starts catching SIGHUP.
func (s *Signals) CatchReload() {
	signal.Notify(s.reload, syscall.SIGHUP)
}

// CatchStop starts catching SIGINT and SIGTERM. Until then they end the process
// at once, which is right while nothing is open.
func (s *Signals) CatchStop() {
	signal.Notify(s.stop, syscall.SIGINT, syscall.SIGTERM)
}

// Release restores the default handling of everything caught.
func (s *Signals) Release() {
	signal.Stop(s.reload)
	signal.Stop(s.stop)
}

// Wait serves signals until the server is shut down: SIGHUP reloads the
// configuration, SIGINT and SIGTERM shut down gracefully. The signals stay
// caught when it returns, so that a late SIGHUP cannot kill a process that is
// on its way out.
//
// shutdownTimeout caps the time spent waiting for goroutines after shutdown is
// signalled. A wedged handler (slow client, stuck syscall) cannot then block
// the process from exiting; the timeout fires and we return with a warning so
// the surrounding process supervisor can take over. Zero disables the cap and
// blocks indefinitely.
func (s *Server) Wait(signals *Signals, shutdownTimeout time.Duration) {
	sig := s.serveReloads(signals)
	slog.Info("Shutdown signal received, closing listeners...", "signal", sig)
	s.gracefulShutdown(shutdownTimeout)
}

// serveReloads reloads on each SIGHUP and returns the signal that ends the
// server.
func (s *Server) serveReloads(signals *Signals) os.Signal {
	for {
		// A pending termination goes before a pending reload, which could
		// hold it up for as long as the reload takes.
		select {
		case sig := <-signals.stop:
			return sig
		default:
		}
		select {
		case sig := <-signals.stop:
			return sig
		case <-signals.reload:
			slog.Info("SIGHUP received, reloading configuration...")
			s.reload()
		}
	}
}
