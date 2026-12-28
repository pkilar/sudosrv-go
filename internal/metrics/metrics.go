// SPDX-License-Identifier: Apache-2.0
// Filename: internal/metrics/metrics.go
package metrics

import (
	"sync/atomic"
	"time"
)

// Metrics holds basic operational metrics for the server.
// All counter fields use atomic.Int64 to enforce atomic access at the type level,
// preventing accidental non-atomic reads or writes.
//
// serverStartUnixNano stores the start time as a single atomic int64 of unix
// nanoseconds. Storing a time.Time directly would not be torn-write-safe — it's
// a two-word struct, and a Reset() racing with GetUptime() could observe a
// half-updated value.
type Metrics struct {
	totalConnections  atomic.Int64
	activeConnections atomic.Int64
	failedConnections atomic.Int64

	totalSessions  atomic.Int64
	activeSessions atomic.Int64
	localSessions  atomic.Int64
	relaySessions  atomic.Int64

	messagesProcessed atomic.Int64
	messageErrors     atomic.Int64

	connectionPanics atomic.Int64
	backgroundPanics atomic.Int64

	// Relay journals no session is writing; see relay.JournalCounts.
	relayJournalsWaiting    atomic.Int64
	relayJournalsRejected   atomic.Int64
	relayJournalsIncomplete atomic.Int64
	relayJournalsFailed     atomic.Int64

	serverStartUnixNano atomic.Int64
}

// Global metrics instance
var Global = newMetrics()

func newMetrics() *Metrics {
	m := &Metrics{}
	m.serverStartUnixNano.Store(time.Now().UnixNano())
	return m
}

// Connection tracking
func (m *Metrics) IncrementConnections() {
	m.totalConnections.Add(1)
	m.activeConnections.Add(1)
}

func (m *Metrics) DecrementActiveConnections() {
	m.activeConnections.Add(-1)
}

func (m *Metrics) IncrementFailedConnections() {
	m.failedConnections.Add(1)
}

// Session tracking
func (m *Metrics) IncrementSessions() {
	m.totalSessions.Add(1)
	m.activeSessions.Add(1)
}

func (m *Metrics) DecrementActiveSessions() {
	m.activeSessions.Add(-1)
}

func (m *Metrics) IncrementLocalSessions() {
	m.localSessions.Add(1)
}

func (m *Metrics) IncrementRelaySessions() {
	m.relaySessions.Add(1)
}

// Message tracking
func (m *Metrics) IncrementMessagesProcessed() {
	m.messagesProcessed.Add(1)
}

func (m *Metrics) IncrementMessageErrors() {
	m.messageErrors.Add(1)
}

// IncrementConnectionPanics counts a connection dropped by a recovered panic.
// Any non-zero value is a server bug worth reporting.
func (m *Metrics) IncrementConnectionPanics() {
	m.connectionPanics.Add(1)
}

// IncrementBackgroundPanics counts a background task, one that serves no
// connection, stopped by a recovered panic. Any non-zero value is a server bug
// worth reporting.
func (m *Metrics) IncrementBackgroundPanics() {
	m.backgroundPanics.Add(1)
}

// SetRelayJournals records how many relay journals are waiting to be delivered
// and how many are parked, by kind. These are levels, not running totals.
func (m *Metrics) SetRelayJournals(waiting, rejected, incomplete, failed int64) {
	m.relayJournalsWaiting.Store(waiting)
	m.relayJournalsRejected.Store(rejected)
	m.relayJournalsIncomplete.Store(incomplete)
	m.relayJournalsFailed.Store(failed)
}

// Getters for safe reading
func (m *Metrics) GetTotalConnections() int64 {
	return m.totalConnections.Load()
}

func (m *Metrics) GetActiveConnections() int64 {
	return m.activeConnections.Load()
}

func (m *Metrics) GetFailedConnections() int64 {
	return m.failedConnections.Load()
}

func (m *Metrics) GetTotalSessions() int64 {
	return m.totalSessions.Load()
}

func (m *Metrics) GetActiveSessions() int64 {
	return m.activeSessions.Load()
}

func (m *Metrics) GetLocalSessions() int64 {
	return m.localSessions.Load()
}

func (m *Metrics) GetRelaySessions() int64 {
	return m.relaySessions.Load()
}

func (m *Metrics) GetMessagesProcessed() int64 {
	return m.messagesProcessed.Load()
}

func (m *Metrics) GetMessageErrors() int64 {
	return m.messageErrors.Load()
}

func (m *Metrics) GetConnectionPanics() int64 {
	return m.connectionPanics.Load()
}

func (m *Metrics) GetBackgroundPanics() int64 {
	return m.backgroundPanics.Load()
}

func (m *Metrics) GetRelayJournalsWaiting() int64 {
	return m.relayJournalsWaiting.Load()
}

func (m *Metrics) GetRelayJournalsRejected() int64 {
	return m.relayJournalsRejected.Load()
}

func (m *Metrics) GetRelayJournalsIncomplete() int64 {
	return m.relayJournalsIncomplete.Load()
}

func (m *Metrics) GetRelayJournalsFailed() int64 {
	return m.relayJournalsFailed.Load()
}

func (m *Metrics) GetUptime() time.Duration {
	return time.Since(time.Unix(0, m.serverStartUnixNano.Load()))
}

// Reset resets all counters to zero. Intended for use in tests.
func (m *Metrics) Reset() {
	m.totalConnections.Store(0)
	m.activeConnections.Store(0)
	m.failedConnections.Store(0)
	m.totalSessions.Store(0)
	m.activeSessions.Store(0)
	m.localSessions.Store(0)
	m.relaySessions.Store(0)
	m.messagesProcessed.Store(0)
	m.messageErrors.Store(0)
	m.connectionPanics.Store(0)
	m.backgroundPanics.Store(0)
	m.SetRelayJournals(0, 0, 0, 0)
	m.serverStartUnixNano.Store(time.Now().UnixNano())
}
