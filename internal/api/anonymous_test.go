// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sudosrv/internal/config"
)

// apiOverBoth runs the test against a plaintext API and a TLS one. secure turns
// a connection into what the server expects.
func apiOverBoth(t *testing.T, test func(t *testing.T, addr, scheme string, secure func(net.Conn) net.Conn)) {
	t.Helper()
	cfg := config.APIConfig{ListenAddress: "127.0.0.1:0", AuthToken: testToken}
	t.Run("plaintext", func(t *testing.T) {
		captureLog(t)
		test(t, listenAndServe(t, cfg, nil), "http", func(c net.Conn) net.Conn { return c })
	})
	t.Run("tls", func(t *testing.T) {
		captureLog(t)
		cert, parsed := selfSigned(t, 1)
		roots := x509.NewCertPool()
		roots.AddCert(parsed)
		tlsCfg := cfg
		// The source below is what serves; the paths only turn TLS on.
		tlsCfg.TLSCertFile, tlsCfg.TLSKeyFile = "unused", "unused"
		addr := listenAndServe(t, tlsCfg, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil })
		test(t, addr, "https", func(c net.Conn) net.Conn {
			return tls.Client(c, &tls.Config{RootCAs: roots, ServerName: "localhost"})
		})
	})
}

// operator sends an authenticated request on a connection of its own, again if
// need be, and returns how long it took to be answered. An attempt is not waited
// for to the end of the time given: under a flood a SYN can be lost, as it can
// with no API behind the port.
func operator(t *testing.T, addr string, secure func(net.Conn) net.Conn, within time.Duration) (time.Duration, int) {
	t.Helper()
	start := time.Now()
	var last error
	for attempts := 1; time.Since(start) < within; attempts++ {
		raw, err := net.DialTimeout("tcp", addr, within)
		if err != nil {
			last = err
			continue
		}
		status, err := func() (int, error) {
			defer func() { _ = raw.Close() }()
			if err := raw.SetDeadline(time.Now().Add(within / 2)); err != nil {
				return 0, err
			}
			return request(secure(raw))
		}()
		if err == nil && status == http.StatusOK {
			return time.Since(start), attempts
		}
		last = fmt.Errorf("status %d: %w", status, err)
	}
	t.Fatalf("no authenticated request was answered within %v: %v", within, last)
	return 0, 0
}

// renewals is how many connections a second a flood opens in place of those
// closed on it. Holding all the places against a client that waits its turn
// takes one for each place every few seconds; this is far more, and few enough
// that the tests do not use up the host's ports. Once the places are all taken,
// each arrival closes the client with probability 1/maxUnauthenticated before
// its token is read; it then tries again.
const renewals = 2000

// flood keeps n connections without the token open to addr until the test ends.
// Each sends opening and waits for the server to close it, and then, if
// renewed, is replaced by another.
func flood(t *testing.T, addr string, n int, opening string, renewed bool) {
	t.Helper()
	var (
		stop  atomic.Bool
		mu    sync.Mutex
		conns = map[net.Conn]bool{}
		wg    sync.WaitGroup
		dials sync.WaitGroup
		done  = make(chan struct{})
		tick  = time.NewTicker(time.Second / renewals)
	)
	t.Cleanup(func() {
		defer tick.Stop()
		close(done)
		mu.Lock()
		stop.Store(true)
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	dials.Add(n)
	for range n {
		wg.Go(func() {
			first := sync.OnceFunc(dials.Done)
			defer first()
			for !stop.Load() {
				c, err := net.DialTimeout("tcp", addr, 5*time.Second)
				if err != nil {
					return
				}
				mu.Lock()
				if stop.Load() {
					mu.Unlock()
					_ = c.Close()
					return
				}
				conns[c] = true
				mu.Unlock()
				_, _ = io.WriteString(c, opening)
				first()
				_, _ = io.Copy(io.Discard, c) // until the server closes it
				mu.Lock()
				delete(conns, c)
				mu.Unlock()
				_ = c.Close()
				if !renewed {
					return
				}
				select {
				case <-tick.C:
				case <-done:
					return
				}
			}
		})
	}
	dials.Wait()
}

// Peers without the token that take all the places they can, however patient and
// coming back at the rate of this flood, do not keep out a peer whose request
// follows its connection at once.
func TestPeersWithoutTheTokenDoNotKeepTheOperatorOut(t *testing.T) {
	var hello string
	{
		client, server := net.Pipe()
		go func() {
			_ = tls.Client(client, &tls.Config{ServerName: "localhost"}).Handshake()
		}()
		buf := make([]byte, 1<<14)
		n, _ := server.Read(buf)
		hello = string(buf[:n])
		_ = server.Close()
		_ = client.Close()
	}
	openings := map[string]string{
		"replayed hello":            hello,
		"silent":                    "",
		"half a request":            "GET /api/v1/sessions HTTP/1.1\r\nHost: x\r\n",
		"an unknown path":           "GET /x HTTP/1.1\r\nHost: x\r\n\r\n",
		"a body that never arrives": "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 4000\r\n\r\n",
	}
	for name, opening := range openings {
		for _, peers := range []int{maxAuthenticated, maxUnauthenticated + 200} {
			// More than there are places of two kinds are enough, one that
			// sends nothing and one that makes the server work.
			if peers > maxAuthenticated && name != "silent" && name != "replayed hello" {
				continue
			}
			for _, renewed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d %s, renewed %t", peers, name, renewed), func(t *testing.T) {
					apiOverBoth(t, func(t *testing.T, addr, _ string, secure func(net.Conn) net.Conn) {
						flood(t, addr, peers, opening, renewed)
						for range 5 {
							took, attempts := operator(t, addr, secure, 3*time.Second)
							if attempts > 1 || took > time.Second {
								t.Logf("answered after %v and %d attempts", took, attempts)
							}
						}
					})
				})
			}
		}
	}
}

// Whatever is asked without the token, the answer is 401 and the connection
// ends with it: no path or method leaves the peer its place.
func TestEveryRequestWithoutTheTokenIsRefusedAndClosed(t *testing.T) {
	requests := []string{
		"GET / HTTP/1.1", "GET /x HTTP/1.1", "GET /api/v1/sessions HTTP/1.1", "GET /api/v1/sessions/a/b HTTP/1.1",
		"GET //api/v1/sessions HTTP/1.1", "GET /api/v1/../x HTTP/1.1", "POST /api/v1/sessions HTTP/1.1",
		"HEAD /x HTTP/1.1", "DELETE /api/v1/relay HTTP/1.1", "OPTIONS * HTTP/1.1", "OPTIONS /x HTTP/1.1",
		"CONNECT example.com:443 HTTP/1.1", "BREW /x HTTP/1.1", "GET http://example.com/x HTTP/1.1",
		"GET /x HTTP/1.0\r\nConnection: keep-alive",
		"PRI * HTTP/2.0",
	}
	apiOverBoth(t, func(t *testing.T, addr, _ string, secure func(net.Conn) net.Conn) {
		log := captureLog(t)
		for _, line := range requests {
			conn := secure(dial(t, addr))
			if _, err := io.WriteString(conn, line+"\r\nHost: api\r\n\r\n"); err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			reader := bufio.NewReader(conn)
			method, _, _ := strings.Cut(line, " ")
			resp, err := http.ReadResponse(reader, &http.Request{Method: method})
			if err != nil {
				t.Fatalf("%s: %v", line, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s: status %d, want 401", line, resp.StatusCode)
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Errorf("%s: after the answer the connection gave %v, want it closed", line, err)
			}
		}
		if !strings.Contains(log.String(), "authentication failed") {
			t.Errorf("no authentication failure was logged: %q", log.String())
		}
	})
}

// What net/http refuses by itself, before authentication is reached, also ends
// the connection.
func TestRequestsRefusedBeforeAuthenticationAreClosed(t *testing.T) {
	requests := map[string]string{
		"not HTTP":            "nonsense\r\n\r\n",
		"no Host":             "GET /x HTTP/1.1\r\n\r\n",
		"unknown expectation": "GET /x HTTP/1.1\r\nHost: x\r\nExpect: everything\r\n\r\n",
		"headers too large":   "GET /x HTTP/1.1\r\nHost: x\r\nX: " + strings.Repeat("a", 1<<15) + "\r\n\r\n",
		"unknown encoding":    "POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n",
	}
	apiOverBoth(t, func(t *testing.T, addr, _ string, secure func(net.Conn) net.Conn) {
		for name, request := range requests {
			conn := secure(dial(t, addr))
			// The server may close before it has taken all of an oversized one.
			_, _ = io.WriteString(conn, request)
			answer, err := io.ReadAll(conn)
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				t.Errorf("%s: the connection was left open after %q", name, answer)
			}
			if strings.HasPrefix(string(answer), "HTTP/1.1 2") {
				t.Errorf("%s: answered %q", name, answer)
			}
		}
	})
}

// The TLS listener speaks HTTP/1.1 only, so that one connection is one request
// at a time, and closing it ends everything on it.
func TestTLSListenerDoesNotOfferHTTP2(t *testing.T) {
	captureLog(t)
	cert, parsed := selfSigned(t, 1)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	addr := listenAndServe(t, config.APIConfig{ListenAddress: "127.0.0.1:0", AuthToken: testToken,
		TLSCertFile: "unused", TLSKeyFile: "unused"},
		func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil })
	conn := tls.Client(dial(t, addr), &tls.Config{RootCAs: roots, ServerName: "localhost",
		NextProtos: []string{"h2", "http/1.1"}})
	if err := conn.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if got := conn.ConnectionState().NegotiatedProtocol; got == "h2" {
		t.Errorf("negotiated %q", got)
	}
}

// ask sends one request on a connection that is being kept, and reports whether
// it is still open afterwards.
func ask(t *testing.T, conn net.Conn, reader *bufio.Reader, path, auth string) (status int, kept bool) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: api\r\n%s\r\n", path, auth); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return resp.StatusCode, !resp.Close
}

// A connection that has presented the token keeps its place whatever arrives
// without one, for as long as it goes on presenting it.
func TestAuthenticatedConnectionsKeepTheirPlace(t *testing.T) {
	const bearer = "Authorization: Bearer " + testToken + "\r\n"
	apiOverBoth(t, func(t *testing.T, addr, _ string, secure func(net.Conn) net.Conn) {
		conn := secure(dial(t, addr))
		reader := bufio.NewReader(conn)
		if status, kept := ask(t, conn, reader, "/api/v1/sessions", bearer); status != http.StatusOK || !kept {
			t.Fatalf("status %d, kept %t", status, kept)
		}
		flood(t, addr, maxUnauthenticated+200, "", false)
		for _, path := range []string{"/api/v1/sessions", "/x"} {
			want := map[string]int{"/api/v1/sessions": http.StatusOK, "/x": http.StatusNotFound}[path]
			if status, kept := ask(t, conn, reader, path, bearer); status != want || !kept {
				t.Errorf("GET %s after the flood: status %d, kept %t; want %d", path, status, kept, want)
			}
		}
		if status, kept := ask(t, conn, reader, "/api/v1/sessions", ""); status != http.StatusUnauthorized || kept {
			t.Errorf("without the token: status %d, kept %t; want 401 and closed", status, kept)
		}
	})
}

// A connection has a few seconds to send its first request.
func TestSilentConnectionIsClosedSoon(t *testing.T) {
	apiOverBoth(t, func(t *testing.T, addr, _ string, _ func(net.Conn) net.Conn) {
		conn := dial(t, addr)
		start := time.Now()
		if err := conn.SetReadDeadline(start.Add(readHeaderTimeout + 3*time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Fatalf("the connection was still open after %v: %v", time.Since(start), err)
		}
		if readHeaderTimeout > 5*time.Second {
			t.Errorf("readHeaderTimeout = %v", readHeaderTimeout)
		}
	})
}

// Failed handshakes, which any peer can produce without end, take a bounded
// part of the daemon's log.
func TestFailedHandshakesAreLoggedAtABoundedRate(t *testing.T) {
	cert, _ := selfSigned(t, 1)
	log := captureLog(t)
	addr := listenAndServe(t, config.APIConfig{ListenAddress: "127.0.0.1:0", AuthToken: testToken,
		TLSCertFile: "unused", TLSKeyFile: "unused"},
		func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil })
	for range 100 {
		conn := dial(t, addr)
		if _, err := io.WriteString(conn, "not a handshake\r\n\r\n"); err != nil {
			t.Fatalf("write: %v", err)
		}
		_, _ = io.Copy(io.Discard, conn) // the server has logged it by now
		_ = conn.Close()
	}
	if got := strings.Count(log.String(), "TLS handshake error"); got == 0 || got > 10 {
		t.Errorf("%d handshake errors logged for 100, want some and at most 10", got)
	}
}

// Every place given out is given back, however the connection ended.
func TestConnectionPlacesAreGivenBack(t *testing.T) {
	captureLog(t)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	limited := newLimitListener(inner)
	var accepted []net.Conn
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := limited.Accept()
			if err != nil {
				return
			}
			accepted = append(accepted, c)
		}
	})
	const peers = maxUnauthenticated + maxAuthenticated
	for range peers {
		dial(t, inner.Addr().String())
	}
	last := dial(t, inner.Addr().String())
	// A newcomer takes the last place, so once the last to be dialed is there
	// all the others have been let in.
	for {
		limited.mu.Lock()
		waiting := limited.unauthenticated
		done := len(waiting) > 0 && waiting[len(waiting)-1].RemoteAddr().String() == last.LocalAddr().String()
		limited.mu.Unlock()
		if done {
			break
		}
		if t.Context().Err() != nil {
			t.Fatal("test ended")
		}
		time.Sleep(time.Millisecond)
	}
	if err := limited.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wg.Wait()
	if limited.authenticated != 0 || len(limited.unauthenticated) != maxUnauthenticated {
		t.Errorf("authenticated = %d, unauthenticated = %d, want 0 and %d",
			limited.authenticated, len(limited.unauthenticated), maxUnauthenticated)
	}
	// Half of them present the token, twice over, more than there are places
	// for, and all are closed, twice.
	conns := make([]*limitConn, len(accepted))
	for i, c := range accepted {
		conn, ok := c.(*limitConn)
		if !ok {
			t.Fatalf("accepted a %T", c)
		}
		conns[i] = conn
		if i%2 == 0 {
			conn.authenticate()
			conn.authenticate()
		}
	}
	if limited.authenticated != maxAuthenticated {
		t.Errorf("authenticated = %d, want %d", limited.authenticated, maxAuthenticated)
	}
	for _, conn := range conns {
		_ = conn.Close()
		_ = conn.Close()
		conn.authenticate()
	}
	if limited.authenticated != 0 || len(limited.unauthenticated) != 0 {
		t.Errorf("authenticated = %d, unauthenticated = %d after closing all, want none",
			limited.authenticated, len(limited.unauthenticated))
	}
}
