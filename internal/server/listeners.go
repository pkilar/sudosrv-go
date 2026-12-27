// SPDX-License-Identifier: Apache-2.0
// Filename: internal/server/listeners.go
package server

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"sudosrv/internal/config"
)

// boundListener pairs a live listener with the CONFIGURATION address string it
// was created from.
//
// The string is what reconciliation compares, not the resolved socket address,
// mirroring C: server_setup() matches the verbatim listen_address strings
// (addr->sa_str) of the new configuration against the existing listeners
// (logsrvd/logsrvd.c:1809-1874). A consequence worth knowing about, shared with
// C: changing DNS so that an unchanged address string now resolves elsewhere
// does NOT rebind, because the string did not change.
// Conformance: docs/logsrvd-reference/ CONF-019.
type boundListener struct {
	addr  string // the configured address string
	isTLS bool
	ln    net.Listener
}

// listenerSet is the address plan a configuration asks for.
func listenerSet(cfg *config.Config) []struct {
	addr  string
	isTLS bool
} {
	var want []struct {
		addr  string
		isTLS bool
	}
	if cfg.Server.ListenAddress != "" {
		want = append(want, struct {
			addr  string
			isTLS bool
		}{cfg.Server.ListenAddress, false})
	}
	if cfg.Server.ListenAddressTLS != "" {
		want = append(want, struct {
			addr  string
			isTLS bool
		}{cfg.Server.ListenAddressTLS, true})
	}
	return want
}

// bindListener binds one listener, wrapping it in TLS served by provider when
// required.
func (s *Server) bindListener(addr string, isTLS bool, provider *tlsConfigProvider) (*boundListener, error) {
	base, err := listenTCP(s.ctx, addr)
	if err != nil {
		kind := "plaintext"
		if isTLS {
			kind = "TLS"
		}
		return nil, fmt.Errorf("failed to start %s listener on %s: %w", kind, addr, err)
	}
	bl := &boundListener{addr: addr, isTLS: isTLS, ln: preSessionListener{base}}
	if isTLS {
		if provider == nil {
			_ = base.Close()
			return nil, fmt.Errorf("internal: TLS listener requested on %s with no TLS configuration built", addr)
		}
		bl.ln = tls.NewListener(bl.ln, provider.listenerConfig())
	}
	return bl, nil
}

// listenerPlan is the change that brings the live listener set in line with a
// configuration. Its new listeners are bound but not yet accepting.
type listenerPlan struct {
	listeners []*boundListener // the set in force once committed
	added     []*boundListener // bound for this plan
	removed   []*boundListener // live now, dropped by the configuration
}

// discard releases what planning bound, leaving the live listeners alone.
func (p *listenerPlan) discard() {
	for _, a := range p.added {
		if err := a.ln.Close(); err != nil {
			slog.Error("Failed to close unused listener", "address", a.addr, "error", err)
		}
	}
}

// planListeners binds every listener cfg asks for that is not already live,
// without changing which listeners are serving. New TLS listeners are served by
// provider.
//
// Every NEW address is bound before any removed one is closed, which is where
// this deliberately parts company with C. C frees the departing listeners first
// and binds afterwards, so a bind failure can leave the daemon with nothing
// listening -- at which point server_reload() calls sudo_fatalx("unable to setup
// listen socket") and the process exits (logsrvd/logsrvd.c:1809-1874). Binding
// first means a reload that cannot be satisfied changes nothing and the daemon
// keeps serving on the addresses it already had, which is the same
// keep-the-previous-config rule the rest of reload() follows.
//
// The one case C handles and this does not is swapping two listeners' ports in a
// single reload: the new bind collides with the old socket that has not been
// released yet. That reload is refused with a clear error and needs either two
// reloads or a restart.
//
// Conformance: docs/logsrvd-reference/ ARCH-019, CONF-019.
func (s *Server) planListeners(cfg *config.Config, provider *tlsConfigProvider) (*listenerPlan, error) {
	want := listenerSet(cfg)

	plan := &listenerPlan{listeners: make([]*boundListener, 0, len(want))}
	used := make(map[*boundListener]bool, len(s.listeners))

	for _, w := range want {
		var match *boundListener
		for _, have := range s.listeners {
			if !used[have] && have.addr == w.addr && have.isTLS == w.isTLS {
				match = have
				break
			}
		}
		if match != nil {
			used[match] = true
			plan.listeners = append(plan.listeners, match)
			continue
		}
		bl, err := s.bindListener(w.addr, w.isTLS, provider)
		if err != nil {
			plan.discard()
			return nil, err
		}
		plan.added = append(plan.added, bl)
		plan.listeners = append(plan.listeners, bl)
	}

	for _, have := range s.listeners {
		if !used[have] {
			plan.removed = append(plan.removed, have)
		}
	}
	return plan, nil
}

// commitListeners retires the listeners the plan drops and starts serving the
// ones it added. Every established connection is left untouched: closing a
// net.Listener stops accepts and nothing more, so in-flight sessions survive a
// listener being removed.
// Conformance: docs/logsrvd-reference/ ARCH-019, CONF-019.
func (s *Server) commitListeners(plan *listenerPlan) {
	for _, have := range plan.removed {
		if err := have.ln.Close(); err != nil {
			slog.Error("Failed to close listener removed by reload", "address", have.addr, "error", err)
		} else {
			slog.Info("Stopped listener removed by reload", "address", have.addr, "tls", have.isTLS)
		}
	}

	s.listeners = plan.listeners

	for _, bl := range plan.added {
		s.waitGroup.Go(func() { s.acceptLoop(bl.ln) })
		slog.Info("Started listener added by reload", "address", bl.addr, "tls", bl.isTLS)
	}
}
