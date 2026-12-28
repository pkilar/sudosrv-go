// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/peer_identity_test.go
package connection

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"maps"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sudosrv/internal/config"
	"sudosrv/internal/protocol"
	"sudosrv/internal/sessions"
	pb "sudosrv/pkg/sudosrv_proto"

	"google.golang.org/protobuf/proto"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// issue returns a new certificate and key; two calls with the same names are a
// certificate and its renewal.
func (ca *testCA) issue(t *testing.T, cn string, names ...string) tls.Certificate {
	t.Helper()
	return ca.issueWith(t, func(template *x509.Certificate) {
		if cn != "" {
			template.Subject = pkix.Name{CommonName: cn}
		}
		for _, name := range names {
			if ip := net.ParseIP(name); ip != nil {
				template.IPAddresses = append(template.IPAddresses, ip)
			} else {
				template.DNSNames = append(template.DNSNames, name)
			}
		}
	})
}

func (ca *testCA) issueWith(t *testing.T, fill func(*x509.Certificate)) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	fill(template)
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// link is how one connection reaches the server.
type link struct {
	// tls is false for the plaintext listener. mutual makes the server require
	// a certificate, which is then cert.
	tls, mutual bool
	cert        tls.Certificate
	tickets     tls.ClientSessionCache
}

func plainLink() link                      { return link{} }
func serverTLSLink() link                  { return link{tls: true} }
func mutualLink(cert tls.Certificate) link { return link{tls: true, mutual: true, cert: cert} }

// dialHandler runs a real Handler over TCP, with TLS as l says.
func dialHandler(t *testing.T, cfg *config.Config, ca *testCA, l link) (*liveHandler, *tls.Config) {
	t.Helper()
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.issue(t, "server", "127.0.0.1")}}
	if l.mutual {
		serverTLS.ClientAuth, serverTLS.ClientCAs = tls.RequireAndVerifyClientCert, ca.pool
	}
	return dialHandlerTLS(t, cfg, ca, l, serverTLS)
}

func dialHandlerTLS(t *testing.T, cfg *config.Config, ca *testCA, l link, serverTLS *tls.Config) (*liveHandler, *tls.Config) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	serverConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if l.tls {
		clientTLS := &tls.Config{RootCAs: ca.pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13, ClientSessionCache: l.tickets}
		if l.mutual {
			clientTLS.Certificates = []tls.Certificate{l.cert}
		}
		clientConn, serverConn = tls.Client(clientConn, clientTLS), tls.Server(serverConn, serverTLS)
	}
	if err := clientConn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	h := NewHandlerWithContext(t.Context(), serverConn, cfg, sessions.NewRegistry())
	lh := &liveHandler{conn: clientConn, client: protocol.NewProcessor(clientConn, clientConn), handler: h, done: make(chan any, 1)}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		h.Handle()
		lh.done <- nil
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		<-exited
	})
	return lh, serverTLS
}

func (lh *liveHandler) hangUp(t *testing.T) {
	t.Helper()
	if err := lh.conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	lh.expectReturned(t)
}

func peerConfig(t *testing.T, mode, dir string) *config.Config {
	t.Helper()
	cfg := validationConfig(t, mode, dir)
	cfg.Server.ServerTimeout = 10 * time.Second
	return cfg
}

// openInterrupted leaves an I/O session with one second of output behind for a
// restart, and returns its log_id.
func openInterrupted(t *testing.T, lh *liveHandler) string {
	t.Helper()
	lh.send(t, acceptOf(&pb.TimeSpec{TvSec: 1}, true, validInfo()))
	logID := lh.reply(t).GetLogId()
	if logID == "" {
		t.Fatal("no log_id reply")
	}
	if got := commitAfter(t, lh, ttyoutOf(&pb.TimeSpec{TvSec: 1}, "BEFORE")); got.GetCommitPoint() == nil {
		t.Fatalf("reply = %v, want a commit_point", got)
	}
	lh.hangUp(t)
	return logID
}

// allStored concatenates what dir holds: log.json, the streams, or a journal.
func allStored(t *testing.T, dir string) string {
	t.Helper()
	var all strings.Builder
	files := storedFiles(t, dir)
	for _, path := range slices.Sorted(maps.Keys(files)) {
		all.WriteString(files[path])
	}
	return all.String()
}

func storedFile(t *testing.T, dir, suffix string) (path string, content []byte) {
	t.Helper()
	for p, c := range storedFiles(t, dir) {
		if strings.HasSuffix(p, suffix) {
			if path != "" {
				t.Fatalf("two files end in %s: %s, %s", suffix, path, p)
			}
			path, content = p, []byte(c)
		}
	}
	if path == "" {
		t.Fatalf("no file ends in %s in %v", suffix, slices.Sorted(maps.Keys(storedFiles(t, dir))))
	}
	return path, content
}

// peerRecords returns, from the session in dir, the client that opened it and
// those that resumed it.
func peerRecords(t *testing.T, mode, dir string) (opened sessions.Peer, resumed []sessions.Peer) {
	t.Helper()
	type line struct {
		Event string         `json:"event"`
		Type  string         `json:"type"`
		Peer  *sessions.Peer `json:"server_peer"`
	}
	decode := func(data []byte) []line {
		var out []line
		for dec := json.NewDecoder(bytes.NewReader(data)); dec.More(); {
			var l line
			if err := dec.Decode(&l); err != nil {
				t.Fatalf("decode %s: %v", data, err)
			}
			out = append(out, l)
		}
		return out
	}
	if mode == "relay" {
		_, data := storedFile(t, dir, ".peer.jsonl")
		lines := decode(data)
		if len(lines) == 0 || lines[0].Event != "open" || lines[0].Peer == nil {
			t.Fatalf("peer record = %s, want the opening client first", data)
		}
		for _, l := range lines[1:] {
			if l.Event != "restart" || l.Peer == nil {
				t.Fatalf("peer record = %s, want restarts after the first line", data)
			}
			resumed = append(resumed, *l.Peer)
		}
		return *lines[0].Peer, resumed
	}
	_, data := storedFile(t, dir, "/log.json")
	records := decode(data)
	if len(records) != 1 || records[0].Peer == nil {
		t.Fatalf("log.json = %s, want a server_peer", data)
	}
	for p, content := range storedFiles(t, dir) {
		if filepath.Base(p) == "events.jsonl" {
			for _, l := range decode([]byte(content)) {
				if l.Type == "restart" && l.Peer != nil {
					resumed = append(resumed, *l.Peer)
				}
			}
		}
	}
	return *records[0].Peer, resumed
}

func requireCertificate(t *testing.T, p sessions.Peer, cn string, dnsNames ...string) {
	t.Helper()
	if host, _, err := net.SplitHostPort(p.Address); err != nil || host != "127.0.0.1" {
		t.Errorf("address = %q, want the client's", p.Address)
	}
	if cn == "" {
		if p.Certificate != nil {
			t.Errorf("certificate = %+v, want none", p.Certificate)
		}
		return
	}
	if p.Certificate == nil || p.Certificate.Subject != "CN="+cn || !slices.Equal(p.Certificate.DNSNames, dnsNames) {
		t.Errorf("certificate = %+v, want CN=%s with %v", p.Certificate, cn, dnsNames)
	}
}

func TestTheClientIsRecordedWithEverySession(t *testing.T) {
	ca := newTestCA(t)
	links := map[string]struct {
		link link
		cn   string
		dns  []string
	}{
		"plaintext":  {link: plainLink()},
		"tls":        {link: serverTLSLink()},
		"mutual tls": {link: mutualLink(ca.issue(t, "web1", "web1.example.org", "a.example.org")), cn: "web1", dns: []string{"a.example.org", "web1.example.org"}},
	}
	for _, mode := range []string{"local", "relay"} {
		for name, tc := range links {
			for _, expectIO := range []bool{true, false} {
				kind := map[bool]string{true: "io", false: "event only"}[expectIO]
				t.Run(mode+"/"+name+"/"+kind, func(t *testing.T) {
					dir := t.TempDir()
					lh, _ := dialHandler(t, peerConfig(t, mode, dir), ca, tc.link)
					accept := acceptOf(&pb.TimeSpec{TvSec: 1}, expectIO, validInfo())
					lh.send(t, accept)
					if expectIO {
						lh.reply(t) // log_id
					} else {
						lh.send(t, exitOf(0, ""))
					}
					address := lh.conn.LocalAddr().String()
					lh.hangUp(t)

					opened, resumed := peerRecords(t, mode, dir)
					requireCertificate(t, opened, tc.cn, tc.dns...)
					if opened.Address != address || len(resumed) != 0 {
						t.Errorf("recorded %q and %d restarts, want %q and none", opened.Address, len(resumed), address)
					}
					// What goes upstream is what the client sent.
					if mode == "relay" {
						if got := journalled(t, dir); !proto.Equal(got[0], accept) {
							t.Errorf("journalled accept = %v, want %v", got[0], accept)
						}
					}
				})
			}
		}
	}
}

func TestARejectRecordNamesTheClient(t *testing.T) {
	ca := newTestCA(t)
	dir := t.TempDir()
	lh, _ := dialHandler(t, peerConfig(t, "local", dir), ca, mutualLink(ca.issue(t, "web1", "web1.example.org")))
	lh.send(t, rejectOf(&pb.TimeSpec{TvSec: 1}, "not allowed", validInfo()))
	lh.hangUp(t)

	opened, _ := peerRecords(t, "local", dir)
	requireCertificate(t, opened, "web1", "web1.example.org")
}

// A resumed TLS session sends no certificate again; the identity has to come
// from the ticket.
func TestAResumedTLSSessionKeepsItsCertificate(t *testing.T) {
	ca := newTestCA(t)
	l := mutualLink(ca.issue(t, "web1", "web1.example.org"))
	l.tickets = tls.NewLRUClientSessionCache(1)
	var serverTLS *tls.Config
	for attempt := range 2 {
		dir := t.TempDir()
		var lh *liveHandler
		if attempt == 0 {
			lh, serverTLS = dialHandler(t, peerConfig(t, "local", dir), ca, l)
		} else {
			lh, _ = dialHandlerTLS(t, peerConfig(t, "local", dir), ca, l, serverTLS)
		}
		lh.send(t, acceptOf(&pb.TimeSpec{TvSec: 1}, true, validInfo()))
		lh.reply(t)
		client, ok := lh.conn.(*tls.Conn)
		if !ok {
			t.Fatalf("connection %d is a %T", attempt, lh.conn)
		}
		if resumed := client.ConnectionState().DidResume; resumed != (attempt == 1) {
			t.Fatalf("connection %d: DidResume = %v", attempt, resumed)
		}
		lh.hangUp(t)
		opened, _ := peerRecords(t, "local", dir)
		requireCertificate(t, opened, "web1", "web1.example.org")
	}
}

func TestSubjectNamesEveryAttribute(t *testing.T) {
	ca := newTestCA(t)
	cn := func(v string) pkix.AttributeTypeAndValue {
		return pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: v}
	}
	raw, err := asn1.Marshal(pkix.RDNSequence{{cn("web2")}, {cn("web1")}})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	two := ca.issueWith(t, func(c *x509.Certificate) { c.RawSubject = raw })
	cert, err := x509.ParseCertificate(two.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if got := peerCertificate(cert).Subject; got != "CN=web1,CN=web2" {
		t.Errorf("subject = %q, want both names", got)
	}
}

func TestRestartNeedsTheCertificateThatOpenedTheSession(t *testing.T) {
	ca := newTestCA(t)
	web1 := func() link { return mutualLink(ca.issue(t, "web1", "web1.example.org")) }
	// Nothing names the holder of these, so only the certificate itself does.
	nameless := mutualLink(ca.issue(t, ""))
	cases := map[string]struct {
		opener, restarter link
		accepted          bool
	}{
		"same certificate, renewed":   {web1(), web1(), true},
		"another subject":             {web1(), mutualLink(ca.issue(t, "web2", "web1.example.org")), false},
		"another name":                {web1(), mutualLink(ca.issue(t, "web1", "web2.example.org")), false},
		"an additional name":          {web1(), mutualLink(ca.issue(t, "web1", "web1.example.org", "web2.example.org")), false},
		"an additional address":       {web1(), mutualLink(ca.issue(t, "web1", "web1.example.org", "10.0.0.1")), false},
		"no client certificate":       {web1(), serverTLSLink(), false},
		"plaintext":                   {web1(), plainLink(), false},
		"plaintext, then plaintext":   {plainLink(), plainLink(), true},
		"plaintext, then certificate": {plainLink(), web1(), true},
		"tls, then plaintext":         {serverTLSLink(), plainLink(), true},
		"tls, then certificate":       {serverTLSLink(), web1(), true},
		"same nameless certificate":   {nameless, nameless, true},
		"another nameless one":        {nameless, mutualLink(ca.issue(t, "")), false},
	}
	for _, mode := range []string{"local", "relay"} {
		for name, tc := range cases {
			t.Run(mode+"/"+name, func(t *testing.T) {
				dir := t.TempDir()
				cfg := peerConfig(t, mode, dir)
				opener, _ := dialHandler(t, cfg, ca, tc.opener)
				logID := openInterrupted(t, opener)
				before := allStored(t, dir)

				lh, _ := dialHandler(t, cfg, ca, tc.restarter)
				lh.send(t, restartFrom(logID, 1))
				if !tc.accepted {
					if got := lh.reply(t).GetError(); got == "" {
						t.Fatal("the restart was not refused")
					}
					lh.expectClosed(t)
					lh.expectReturned(t)
					if after := allStored(t, dir); after != before {
						t.Errorf("the refused restart changed what is stored:\n%q\nwas\n%q", after, before)
					}
					return
				}
				if mode == "local" {
					if got := lh.reply(t).GetLogId(); got != logID {
						t.Fatalf("log_id = %q, want %q", got, logID)
					}
				}
				if got := commitAfter(t, lh, ttyoutOf(&pb.TimeSpec{TvSec: 1}, "AFTER")); got.GetCommitPoint() == nil {
					t.Fatalf("reply = %v, want a commit_point", got)
				}
				address := lh.conn.LocalAddr().String()
				lh.hangUp(t)

				opened, resumed := peerRecords(t, mode, dir)
				if len(resumed) != 1 || resumed[0].Address != address {
					t.Fatalf("restarts recorded = %+v, want one from %s", resumed, address)
				}
				if opened.Address == address {
					t.Errorf("the restart replaced the opening client with %s", address)
				}
				if tc.restarter.mutual != (resumed[0].Certificate != nil) {
					t.Errorf("restarting certificate = %+v", resumed[0].Certificate)
				}
				if tc.opener.mutual != (opened.Certificate != nil) {
					t.Errorf("opening certificate = %+v", opened.Certificate)
				}
			})
		}
	}
}

// The first restart without a certificate must not become what later ones are
// held to, and a refusal must not stop the rightful client.
func TestRefusedRestartLeavesTheSessionToItsOwner(t *testing.T) {
	ca := newTestCA(t)
	for _, mode := range []string{"local", "relay"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			cfg := peerConfig(t, mode, dir)
			opener, _ := dialHandler(t, cfg, ca, mutualLink(ca.issue(t, "web1", "web1.example.org")))
			logID := openInterrupted(t, opener)

			for range 2 {
				other, _ := dialHandler(t, cfg, ca, mutualLink(ca.issue(t, "web2", "web2.example.org")))
				other.send(t, restartFrom(logID, 1))
				if got := other.reply(t).GetError(); got == "" {
					t.Fatal("another host resumed the session")
				}
				other.expectClosed(t)
				other.expectReturned(t)
			}

			owner, _ := dialHandler(t, cfg, ca, mutualLink(ca.issue(t, "web1", "web1.example.org")))
			owner.send(t, restartFrom(logID, 1))
			if mode == "local" {
				owner.reply(t) // log_id
			}
			if got := commitAfter(t, owner, ttyoutOf(&pb.TimeSpec{TvSec: 1}, "AFTER")); got.GetCommitPoint() == nil {
				t.Fatalf("reply = %v, want a commit_point", got)
			}
			owner.hangUp(t)
		})
	}
}

// Sessions stored before the client was recorded stay resumable; a record that
// is there and cannot be read does not count as none.
func TestRestartWithoutAUsableClientRecord(t *testing.T) {
	ca := newTestCA(t)
	rewrite := func(t *testing.T, mode, dir string, change func(content []byte) []byte) {
		suffix := map[string]string{"local": "/log.json", "relay": ".peer.jsonl"}[mode]
		path, content := storedFile(t, dir, suffix)
		if err := os.WriteFile(path, change(content), 0600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	setPeer := func(value any) func([]byte) []byte {
		return func(content []byte) []byte {
			var record map[string]any
			if err := json.Unmarshal(content, &record); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if value == "absent" {
				delete(record, "server_peer")
			} else {
				record["server_peer"] = value
			}
			out, err := json.Marshal(record)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			return out
		}
	}
	replace := func(with string) func([]byte) []byte {
		return func([]byte) []byte { return []byte(with) }
	}
	cases := map[string]struct {
		mode     string
		change   func([]byte) []byte // nil removes the relay's record
		accepted bool
	}{
		"local, older session": {"local", setPeer("absent"), true},
		"local, text":          {"local", setPeer("web1"), false},
		"local, null":          {"local", setPeer(nil), false},
		"local, list":          {"local", setPeer([]int{1}), false},
		"relay, older session": {"relay", nil, true},
		"relay, empty":         {"relay", replace(""), false},
		"relay, torn":          {"relay", replace(`{"event":"open","server_`), false},
		"relay, not json":      {"relay", replace("web1\n"), false},
		"relay, unknown event": {"relay", replace("{}\n"), false},
		"relay, only restarts": {"relay", replace(`{"event":"restart","server_peer":{}}` + "\n"), true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := peerConfig(t, tc.mode, dir)
			opener, _ := dialHandler(t, cfg, ca, mutualLink(ca.issue(t, "web1", "web1.example.org")))
			logID := openInterrupted(t, opener)
			if tc.change == nil {
				path, _ := storedFile(t, dir, ".peer.jsonl")
				if err := os.Remove(path); err != nil {
					t.Fatalf("Remove: %v", err)
				}
			} else {
				rewrite(t, tc.mode, dir, tc.change)
			}

			lh, _ := dialHandler(t, cfg, ca, plainLink())
			lh.send(t, restartFrom(logID, 1))
			if tc.mode == "local" || !tc.accepted {
				if reply := lh.reply(t); (reply.GetError() == "") != tc.accepted {
					t.Fatalf("reply = %v, accepted should be %v", reply, tc.accepted)
				}
			}
			if tc.accepted {
				if got := commitAfter(t, lh, ttyoutOf(&pb.TimeSpec{TvSec: 1}, "AFTER")); got.GetCommitPoint() == nil {
					t.Fatalf("reply = %v, want a commit_point", got)
				}
				lh.hangUp(t)
			}
		})
	}
}

func TestSubmitHostMustMatchTheCertificate(t *testing.T) {
	ca := newTestCA(t)
	named := ca.issue(t, "cn-only.example.org", "host.example.org", "10.1.2.3")
	wildcard := ca.issue(t, "w", "*.example.org")
	cases := map[string]struct {
		link     link
		host     *pb.InfoMessage
		accepted bool
	}{
		"DNS name":                 {mutualLink(named), strInfo("submithost", "host.example.org"), true},
		"DNS name in other case":   {mutualLink(named), strInfo("submithost", "HOST.Example.ORG"), true},
		"IP address":               {mutualLink(named), strInfo("submithost", "10.1.2.3"), true},
		"wildcard":                 {mutualLink(wildcard), strInfo("submithost", "a.example.org"), true},
		"two labels in a wildcard": {mutualLink(wildcard), strInfo("submithost", "a.b.example.org"), false},
		"the wildcard itself":      {mutualLink(wildcard), strInfo("submithost", "*.example.org"), false},
		"another host":             {mutualLink(named), strInfo("submithost", "other.example.org"), false},
		"short name":               {mutualLink(named), strInfo("submithost", "host"), false},
		"common name only":         {mutualLink(named), strInfo("submithost", "cn-only.example.org"), false},
		"another address":          {mutualLink(named), strInfo("submithost", "10.1.2.4"), false},
		"name and a NUL":           {mutualLink(named), strInfo("submithost", "host.example.org\x00.evil"), false},
		"no client certificate":    {serverTLSLink(), strInfo("submithost", "host.example.org"), false},
		"plaintext":                {plainLink(), strInfo("submithost", "host.example.org"), false},
	}
	for _, mode := range []string{"local", "relay"} {
		for name, tc := range cases {
			for _, expectIO := range []bool{true, false} {
				kind := map[bool]string{true: "io", false: "event only"}[expectIO]
				t.Run(mode+"/"+name+"/"+kind, func(t *testing.T) {
					dir := t.TempDir()
					cfg := peerConfig(t, mode, dir)
					cfg.Server.TLSCheckSubmitHost = true
					lh, _ := dialHandler(t, cfg, ca, tc.link)
					lh.send(t, acceptOf(&pb.TimeSpec{TvSec: 1}, expectIO, infoWith("submithost", tc.host)))
					if !tc.accepted {
						if reply := lh.reply(t); reply.GetError() == "" {
							t.Fatalf("reply = %v, want an error", reply)
						}
						lh.expectClosed(t)
						lh.expectReturned(t)
						if files := storedFiles(t, dir); len(files) != 0 {
							t.Errorf("stored %v", slices.Collect(maps.Keys(files)))
						}
						return
					}
					if expectIO {
						if reply := lh.reply(t); reply.GetLogId() == "" {
							t.Fatalf("reply = %v, want a log_id", reply)
						}
					} else {
						lh.send(t, exitOf(0, ""))
					}
					lh.hangUp(t)
					if len(storedFiles(t, dir)) == 0 {
						t.Error("nothing stored")
					}
				})
			}
		}
	}
}

// An accept inside a session names a host of its own.
func TestSubCommandSubmitHostMustMatchTheCertificate(t *testing.T) {
	ca := newTestCA(t)
	cert := ca.issue(t, "web1", "web1")
	for _, mode := range []string{"local", "relay"} {
		for _, resumed := range []bool{false, true} {
			// The refused name is looked for in all that is stored, so it must not
			// be one that the UUIDs there can spell, as "db1" can.
			for host, accepted := range map[string]bool{"web1": true, "other-host": false} {
				name := mode + "/" + map[bool]string{false: "new", true: "resumed"}[resumed] + "/" + host
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					cfg := peerConfig(t, mode, dir)
					cfg.Server.TLSCheckSubmitHost = true
					lh, _ := dialHandler(t, cfg, ca, mutualLink(cert))
					lh.send(t, acceptOf(&pb.TimeSpec{TvSec: 1}, true, validInfo()))
					logID := lh.reply(t).GetLogId()
					if resumed {
						commitAfter(t, lh, ttyoutOf(&pb.TimeSpec{TvSec: 1}, "x"))
						lh.hangUp(t)
						lh, _ = dialHandler(t, cfg, ca, mutualLink(cert))
						lh.send(t, restartFrom(logID, 1))
						if mode == "local" {
							lh.reply(t)
						}
					}
					lh.send(t, acceptOf(&pb.TimeSpec{TvSec: 2}, false,
						infoWith("submithost", strInfo("submithost", host))))
					if !accepted {
						if reply := lh.reply(t); reply.GetError() == "" {
							t.Fatalf("reply = %v, want an error", reply)
						}
						lh.expectClosed(t)
						lh.expectReturned(t)
						if strings.Contains(allStored(t, dir), host) {
							t.Error("the refused sub-command was stored")
						}
						return
					}
					// A local session answers a sub-command accept with its log_id.
					if mode == "local" {
						if reply := lh.reply(t); reply.GetLogId() == "" {
							t.Fatalf("reply to the sub-command = %v, want the log_id", reply)
						}
					}
					if reply := commitAfter(t, lh, ttyoutOf(&pb.TimeSpec{TvSec: 1}, "y")); reply.GetCommitPoint() == nil {
						t.Fatalf("reply = %v", reply)
					}
					lh.hangUp(t)
				})
			}
		}
	}
}

func TestSubmitHostIsNotCheckedByDefault(t *testing.T) {
	ca := newTestCA(t)
	dir := t.TempDir()
	lh, _ := dialHandler(t, peerConfig(t, "local", dir), ca, mutualLink(ca.issue(t, "web1", "web1")))
	lh.send(t, acceptOf(&pb.TimeSpec{TvSec: 1}, true, infoWith("submithost", strInfo("submithost", "somewhere-else"))))
	if reply := lh.reply(t); reply.GetLogId() == "" {
		t.Fatalf("reply = %v, want a log_id", reply)
	}
	lh.hangUp(t)
}
