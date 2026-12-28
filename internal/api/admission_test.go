// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"sudosrv/internal/config"
	"sudosrv/internal/sessions"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeConn is a connection that only records that it was closed.
type fakeConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *fakeConn) Close() error         { c.closed.Store(true); return nil }
func (c *fakeConn) RemoteAddr() net.Addr { return &net.TCPAddr{} }

// fakeListener accepts one fakeConn for each call.
type fakeListener struct {
	net.Listener
	conns []*fakeConn
}

func (l *fakeListener) Accept() (net.Conn, error) {
	l.conns = append(l.conns, &fakeConn{})
	return l.conns[len(l.conns)-1], nil
}

// underlying is the fakeConn that c was accepted on.
func underlying(t *testing.T, c *limitConn) *fakeConn {
	t.Helper()
	fake, ok := c.Conn.(*fakeConn)
	if !ok {
		t.Fatalf("a connection on a %T", c.Conn)
	}
	return fake
}

func accept(t *testing.T, l *limitListener) *limitConn {
	t.Helper()
	c, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	conn, ok := c.(*limitConn)
	if !ok {
		t.Fatalf("accepted a %T", c)
	}
	return conn
}

// When the places without the token are all taken, the connection closed is the
// one chosen among those that hold them: never the newcomer, never one that has
// presented the token.
func TestTheChosenConnectionWithoutTheTokenIsClosed(t *testing.T) {
	captureLog(t)
	inner := &fakeListener{}
	l := newLimitListener(inner)
	chosen, asked := 0, 0
	l.choose = func(n int) int {
		asked = n
		return chosen
	}

	var operators []*limitConn
	for range maxAuthenticated {
		conn := accept(t, l)
		if !conn.authenticate() {
			t.Fatal("a token holder was turned away with places free")
		}
		operators = append(operators, conn)
	}
	for range maxUnauthenticated {
		accept(t, l)
	}
	if asked != 0 {
		t.Fatalf("a connection was chosen for closing with a place free")
	}

	closed := func() (all []int) {
		for i, c := range inner.conns {
			if c.closed.Load() {
				all = append(all, i)
			}
		}
		return all
	}
	var want []int
	for _, chosen = range []int{7, maxUnauthenticated - 1, 0, 7} {
		victim := l.unauthenticated[chosen]
		newcomer := accept(t, l)
		if asked != maxUnauthenticated {
			t.Errorf("chose among %d connections, want %d", asked, maxUnauthenticated)
		}
		want = append(want, slices.Index(inner.conns, underlying(t, victim)))
		slices.Sort(want)
		if got := closed(); !slices.Equal(got, want) {
			t.Fatalf("choosing %d closed connections %v, want %v", chosen, got, want)
		}
		if !slices.Contains(l.unauthenticated, newcomer) || slices.Contains(l.unauthenticated, victim) {
			t.Error("the newcomer did not take the place of the one closed")
		}
		// net/http closes the connection it lost; that gives nothing back twice.
		if err := victim.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if l.authenticated != maxAuthenticated || len(l.unauthenticated) != maxUnauthenticated {
			t.Fatalf("authenticated = %d, unauthenticated = %d", l.authenticated, len(l.unauthenticated))
		}
	}
	for _, conn := range operators {
		if underlying(t, conn).closed.Load() {
			t.Fatal("a connection that had presented the token was closed")
		}
	}
	for i, conn := range l.unauthenticated {
		if conn.slot != i {
			t.Fatalf("connection at %d says it is at %d", i, conn.slot)
		}
	}
}

// The choice falls evenly on the connections waiting, however long they have
// waited, so that one of them outlasts k arrivals with probability
// (1-1/maxUnauthenticated)^k and no number of them is certain to close it.
func TestEveryWaitingConnectionIsAsLikelyToBeClosed(t *testing.T) {
	captureLog(t)
	inner := &fakeListener{}
	l := newLimitListener(inner)
	l.choose = rand.New(rand.NewPCG(1, 2)).IntN
	age := map[*limitConn]int{}
	arrivals := 0
	arrive := func() *limitConn {
		conn := accept(t, l)
		arrivals++
		age[conn] = arrivals
		return conn
	}
	for range maxUnauthenticated {
		arrive()
	}

	// Where the one closed stood among those waiting, oldest first, in eighths.
	const draws, parts = 16000, 8
	var tally [parts]int
	for range draws {
		waiting := slices.Clone(l.unauthenticated)
		arrive()
		for _, conn := range waiting {
			if !underlying(t, conn).closed.Load() {
				continue
			}
			older := 0
			for _, other := range waiting {
				if age[other] < age[conn] {
					older++
				}
			}
			tally[older*parts/maxUnauthenticated]++
		}
	}
	for i, n := range tally {
		if want := draws / parts; n < want*9/10 || n > want*11/10 {
			t.Errorf("eighth %d by age was closed %d times, want about %d: %v", i, n, want, tally)
		}
	}

	// A client's connection and the 45 that arrive before its request: 300 a
	// second, for 150 ms.
	const trials, newer = 2000, 45
	survived := 0
	for range trials {
		operator := arrive()
		for range newer {
			arrive()
		}
		if !underlying(t, operator).closed.Load() {
			survived++
		}
	}
	want := math.Pow(1-1.0/maxUnauthenticated, newer)
	if got := float64(survived) / trials; math.Abs(got-want) > 0.02 {
		t.Errorf("outlasted %d newer arrivals %.3f of the time, want about %.3f", newer, got, want)
	}
}

// A client whose request is 150 ms behind its connection, as a remote one's is,
// is served while peers without the token arrive at 300 a second and hold every
// place there is for them.
func TestOperatorWithALateRequestIsServedUnderAFlood(t *testing.T) {
	const (
		delay    = 150 * time.Millisecond
		peers    = 200 // arrivals a second without the token
		tries    = 150 // at 100 a second, which makes 300 arrivals a second
		required = tries * 9 / 10
	)
	apiOverBoth(t, func(t *testing.T, addr, scheme string, secure func(net.Conn) net.Conn) {
		log := captureLog(t)
		var (
			mu   sync.Mutex
			held []net.Conn
		)
		t.Cleanup(func() {
			for _, c := range held {
				_ = c.Close()
			}
		})
		connect := func() {
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
		for range maxUnauthenticated {
			connect()
		}

		var (
			wg     sync.WaitGroup
			served atomic.Int32
		)
		ask := func() {
			raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				return
			}
			defer func() { _ = raw.Close() }()
			if raw.SetDeadline(time.Now().Add(3*time.Second)) != nil {
				return
			}
			conn := secure(raw)
			if tlsConn, ok := conn.(*tls.Conn); ok {
				time.Sleep(delay / 2)
				if tlsConn.HandshakeContext(t.Context()) != nil {
					return
				}
				time.Sleep(delay / 2)
			} else {
				time.Sleep(delay)
			}
			if status, err := request(conn); err == nil && status == http.StatusOK {
				served.Add(1)
			}
		}
		// The arrivals are paced by the clock, so that a late tick is made up.
		start := time.Now()
		for i := range tries * 3 {
			time.Sleep(time.Until(start.Add(time.Duration(i) * time.Second / (peers * 3 / 2))))
			if i%3 == 0 {
				wg.Go(ask)
			} else {
				connect()
			}
		}
		wg.Wait()
		if !strings.Contains(log.String(), "closing one at random") {
			t.Fatal("the places without the token were never all taken")
		}
		if got := served.Load(); got < required {
			t.Errorf("%d of %d requests were served, want at least %d", got, tries, required)
		}
		t.Logf("%s: %d of %d served", scheme, served.Load(), tries)
	})
}

// A request without the token ends its connection with the answer, though it
// announces a body it has not sent.
func TestRefusedConnectionDoesNotWaitForTheBody(t *testing.T) {
	const head = "POST /api/v1/sessions HTTP/1.1\r\nHost: x\r\n"
	requests := map[string]string{
		"a length and no body":   head + "Content-Length: 4000\r\n\r\n",
		"part of the body":       head + "Content-Length: 4000\r\n\r\nabc",
		"a huge length":          head + "Content-Length: 1073741824\r\n\r\n",
		"chunks that never come": head + "Transfer-Encoding: chunked\r\n\r\n",
		"half a chunk":           head + "Transfer-Encoding: chunked\r\n\r\n10\r\nabc",
		"a body awaiting leave":  head + "Content-Length: 4000\r\nExpect: 100-continue\r\n\r\n",
		"a GET with a length":    "GET /x HTTP/1.1\r\nHost: x\r\nContent-Length: 4000\r\n\r\n",
		"a wrong token":          head + "Authorization: Bearer no\r\nContent-Length: 4000\r\n\r\n",
		"keep-alive asked for":   head + "Connection: keep-alive\r\nContent-Length: 4000\r\n\r\n",
	}
	apiOverBoth(t, func(t *testing.T, addr, _ string, secure func(net.Conn) net.Conn) {
		for name, request := range requests {
			conn := secure(dial(t, addr))
			start := time.Now()
			if _, err := io.WriteString(conn, request); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			answer, err := io.ReadAll(conn)
			if took := time.Since(start); took > time.Second {
				t.Errorf("%s: the connection was closed after %v (%v), want within a second", name, took, err)
			}
			if !strings.HasPrefix(string(answer), "HTTP/1.1 401") {
				t.Errorf("%s: answered %q, want 401", name, answer)
			}
		}
	})
}

// A request net/http refuses by itself never reaches authentication; what it
// waits for its body is bounded by the time a request has to arrive.
func TestUnknownExpectationDoesNotHoldItsConnection(t *testing.T) {
	captureLog(t)
	addr := listenAndServe(t, config.APIConfig{ListenAddress: "127.0.0.1:0", AuthToken: testToken}, nil)
	conn := dial(t, addr)
	start := time.Now()
	if err := conn.SetDeadline(start.Add(readHeaderTimeout + 3*time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	const request = "POST /x HTTP/1.1\r\nHost: x\r\nExpect: everything\r\nContent-Length: 4000\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write: %v", err)
	}
	answer, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("the connection was still open after %v: %v", time.Since(start), err)
	}
	if !strings.HasPrefix(string(answer), "HTTP/1.1 417") {
		t.Errorf("answered %q, want 417", answer)
	}
}

// The places of the token holders come back from connections left idle.
func TestIdleAuthenticatedConnectionsGiveTheirPlacesBack(t *testing.T) {
	captureLog(t)
	srv, err := NewServer(config.APIConfig{ListenAddress: "127.0.0.1:0", AuthToken: testToken}, sessions.NewRegistry())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if srv.httpSrv.IdleTimeout != idleTimeout || idleTimeout > time.Minute {
		t.Fatalf("IdleTimeout = %v, idleTimeout = %v, want both at most a minute", srv.httpSrv.IdleTimeout, idleTimeout)
	}
	srv.httpSrv.IdleTimeout = time.Second // the wait is what is under test
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Serve() })
	t.Cleanup(func() {
		_ = srv.httpSrv.Close()
		wg.Wait()
	})

	const bearer = "Authorization: Bearer " + testToken + "\r\n"
	held := make([]net.Conn, maxAuthenticated)
	for i := range held {
		held[i] = dial(t, srv.Addr().String())
		status, kept := ask(t, held[i], bufio.NewReader(held[i]), "/api/v1/sessions", bearer)
		if status != http.StatusOK || !kept {
			t.Fatalf("connection %d: status %d, kept %t", i+1, status, kept)
		}
	}
	for i, conn := range held {
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("idle connection %d: %v, want it closed", i+1, err)
		}
	}
	for i := range maxAuthenticated {
		conn := dial(t, srv.Addr().String())
		status, _ := ask(t, conn, bufio.NewReader(conn), "/api/v1/sessions", bearer)
		if status != http.StatusOK {
			t.Fatalf("connection %d after the idle ones: status %d", i+1, status)
		}
	}
}
