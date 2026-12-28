// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/pool.go
package relay

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// maxDeliveries is how many journals are delivered at once, however many are
// waiting and whatever queued them. Each delivery takes a goroutine, an upstream
// connection and two descriptors at most, so eight drain a backlog quickly
// while leaving nearly all of an upstream's connections and this daemon's
// descriptors to live sessions.
const maxDeliveries = 8

// maxUnfinishedDeliveries is how many of those may be of unfinished I/O
// sessions. Each keeps its worker until the upstream's commit points settle,
// which takes tens of seconds, so a burst of abandoned sessions would otherwise
// keep every finished one waiting behind them.
const maxUnfinishedDeliveries = maxDeliveries / 2

// deliveryPool forwards journals, maxDeliveries at a time. A journal is either
// ready, in the order it was queued, or delayed until its next attempt is due,
// or with a worker. A delayed one costs no goroutine: there is one timer for all
// of them, and workers exist only while something is ready.
type deliveryPool struct {
	mu      sync.Mutex
	idle    *sync.Cond // signalled when a worker or a purge ends
	ready   []*delivery
	delayed []*delivery // by due time, the next one first
	timer   *time.Timer // fires when the first delayed delivery is due
	workers int
	// unfinished counts the workers delivering an unfinished I/O session.
	unfinished int
	purging    int
	watched    map[<-chan struct{}]bool // Done channels with a purge registered
}

// deliveries is the pool of the process.
var deliveries = newDeliveryPool()

func newDeliveryPool() *deliveryPool {
	p := &deliveryPool{watched: map[<-chan struct{}]bool{}}
	p.idle = sync.NewCond(&p.mu)
	return p
}

// WaitDeliveries blocks until no delivery is running. Call it after cancelling
// the context the sessions and orphan recovery were given, which also drops what
// is queued. Every journal not delivered by then stays in the cache directory
// for the next start.
func WaitDeliveries() { deliveries.wait() }

// add queues d for an attempt at once. It takes over the journal.
func (p *deliveryPool) add(d *delivery) {
	p.mu.Lock()
	cancelled := d.cancelled() != nil
	if !cancelled && !d.exhausted() {
		p.watchLocked(d.watch)
		p.ready = append(p.ready, d)
		p.dispatchLocked()
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	if !cancelled {
		logExhausted(d)
	}
	d.finish(d.cancelled())
}

// watchLocked arranges for the cancellation of ctx to purge the queues.
func (p *deliveryPool) watchLocked(ctx context.Context) {
	done := ctx.Done()
	if done == nil || p.watched[done] {
		return
	}
	p.watched[done] = true
	context.AfterFunc(ctx, func() {
		p.mu.Lock()
		delete(p.watched, done)
		p.mu.Unlock()
		p.purge()
	})
}

// dispatchLocked moves what is due to the ready queue, starts workers for it and
// sets the timer for the rest.
func (p *deliveryPool) dispatchLocked() {
	now := time.Now()
	due := 0
	for due < len(p.delayed) && !p.delayed[due].due.After(now) {
		due++
	}
	p.ready = append(p.ready, p.delayed[:due]...)
	p.delayed = slices.Delete(p.delayed, 0, due)
	for range min(maxDeliveries-p.workers, len(p.ready)) {
		p.workers++
		go p.work()
	}

	switch {
	case len(p.delayed) == 0:
		if p.timer != nil {
			p.timer.Stop()
		}
	case p.timer == nil:
		p.timer = time.AfterFunc(p.delayed[0].due.Sub(now), func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.dispatchLocked()
		})
	default:
		p.timer.Reset(p.delayed[0].due.Sub(now))
	}
}

// work makes attempts until nothing is ready that it may take. What is ready is
// taken in order, passing over unfinished sessions while their share of the
// workers is in use; the worker that ends one of those comes back for them.
func (p *deliveryPool) work() {
	for {
		p.mu.Lock()
		next := slices.IndexFunc(p.ready, func(d *delivery) bool {
			return !d.unfinished || p.unfinished < maxUnfinishedDeliveries
		})
		if next < 0 {
			p.workers--
			p.idle.Broadcast()
			p.mu.Unlock()
			return
		}
		d := p.ready[next]
		p.ready = slices.Delete(p.ready, next, next+1)
		if d.unfinished {
			p.unfinished++
		}
		p.mu.Unlock()
		p.try(d)
		if d.unfinished {
			p.mu.Lock()
			p.unfinished--
			p.mu.Unlock()
		}
	}
}

// delayLocked files d among the delayed deliveries.
func (p *deliveryPool) delayLocked(d *delivery) {
	i, _ := slices.BinarySearchFunc(p.delayed, d.due, func(other *delivery, due time.Time) int {
		return other.due.Compare(due)
	})
	p.delayed = slices.Insert(p.delayed, i, d)
}

// try makes one attempt at d, then gives the journal up or queues it again.
func (p *deliveryPool) try(d *delivery) {
	retry, err := false, d.cancelled()
	if err == nil {
		retry, err = d.attempt()
		d.attempts++
	}
	switch {
	case !retry, d.cancelled() != nil:
	case d.exhausted():
		logExhausted(d)
	default:
		wait := d.backoff()
		slog.Info("Waiting before next upstream attempt", "log_id", d.logID, "file", d.path, "duration", wait)
		d.report(err)
		p.mu.Lock()
		// Asked under the lock: a purge for a later cancellation sees it.
		if d.cancelled() == nil {
			d.due = time.Now().Add(wait)
			p.delayLocked(d)
			p.dispatchLocked()
			p.mu.Unlock()
			return
		}
		p.mu.Unlock()
	}
	d.finish(err)
}

func logExhausted(d *delivery) {
	slog.Error("Relay session has exhausted all reconnect attempts. The cached log remains on disk.",
		"log_id", d.logID, "file", d.path, "attempts", d.config.ReconnectAttempts)
}

// purge drops the queued deliveries whose context is cancelled.
func (p *deliveryPool) purge() {
	var dropped []*delivery
	cancelled := func(d *delivery) bool {
		if d.cancelled() == nil {
			return false
		}
		dropped = append(dropped, d)
		return true
	}
	p.mu.Lock()
	p.ready = slices.DeleteFunc(p.ready, cancelled)
	p.delayed = slices.DeleteFunc(p.delayed, cancelled)
	p.dispatchLocked()
	p.purging++
	p.mu.Unlock()

	if len(dropped) > 0 {
		slog.Info("Relay deliveries cancelled; their journals stay in the cache", "count", len(dropped))
	}
	for _, d := range dropped {
		d.finish(d.cancelled())
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.purging--
	p.idle.Broadcast()
}

func (p *deliveryPool) wait() {
	p.purge() // without waiting for the registered one to run
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.workers > 0 || p.purging > 0 {
		p.idle.Wait()
	}
}
