// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/peer.go

package connection

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"sudosrv/internal/eventlog"
	"sudosrv/internal/sessions"
	pb "sudosrv/pkg/sudosrv_proto"
)

// errSubmitHostMismatch refuses an accept under server.tls_check_submithost.
var errSubmitHostMismatch = errors.New("submithost does not match the client certificate")

// clientCertificate returns the certificate the handshake verified, or nil.
// A certificate that was only presented, and checked against nothing, says
// nothing about who sent it.
func (h *Handler) clientCertificate() *x509.Certificate {
	conn, ok := h.conn.(*tls.Conn)
	if !ok {
		return nil
	}
	chains := conn.ConnectionState().VerifiedChains
	if len(chains) == 0 || len(chains[0]) == 0 {
		return nil
	}
	return chains[0][0]
}

// peer is what is stored with a session about the client on this connection.
func (h *Handler) peer() sessions.Peer {
	var p sessions.Peer
	if addr := h.conn.RemoteAddr(); addr != nil {
		p.Address = addr.String()
	}
	if cert := h.clientCertificate(); cert != nil {
		p.Certificate = peerCertificate(cert)
	}
	return p
}

// subjectName is the subject as the certificate spells it. cert.Subject keeps
// only the last of repeated attributes, so two subjects could read alike there.
func subjectName(cert *x509.Certificate) string {
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(cert.RawSubject, &rdns); err != nil || len(rest) != 0 {
		return cert.Subject.String()
	}
	return rdns.String()
}

func peerCertificate(cert *x509.Certificate) *sessions.PeerCertificate {
	// Escaped as stored, so that what is read back compares equal.
	names := func(values []string) []string {
		var out []string
		for _, v := range values {
			out = append(out, eventlog.EscapeInvalidUTF8(v))
		}
		slices.Sort(out)
		return out
	}
	var ips, uris []string
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	for _, uri := range cert.URIs {
		uris = append(uris, uri.String())
	}
	id := &sessions.PeerCertificate{
		Subject:        eventlog.EscapeInvalidUTF8(subjectName(cert)),
		DNSNames:       names(cert.DNSNames),
		IPAddresses:    names(ips),
		EmailAddresses: names(cert.EmailAddresses),
		URIs:           names(uris),
	}
	if id.Subject == "" && len(id.DNSNames)+len(id.IPAddresses)+len(id.EmailAddresses)+len(id.URIs) == 0 {
		sum := sha256.Sum256(cert.Raw)
		id.SHA256 = hex.EncodeToString(sum[:])
	}
	return id
}

// logPeer puts the client's identity in the daemon's log beside the session or
// record it sent. A relay keeps it with the journal only until the journal is
// delivered, and never sends it upstream.
func (h *Handler) logPeer(logID string) {
	slog.Info("Recorded client identity", append(peerAttrs(h.peer()), "log_id", logID)...)
}

// reportRefusedResume names the client whose restart was refused because
// another one opened the session.
func (h *Handler) reportRefusedResume(restartMsg *pb.RestartMessage, err error) {
	if errors.Is(err, sessions.ErrPeerMismatch) {
		slog.Warn("Refused to resume a session opened with another client certificate",
			append(peerAttrs(h.peer()), "log_id", eventlog.EscapeInvalidUTF8(restartMsg.GetLogId()))...)
	}
}

func peerAttrs(p sessions.Peer) []any {
	attrs := []any{"remote_addr", p.Address}
	if c := p.Certificate; c != nil {
		attrs = append(attrs, "cert_subject", c.Subject, "cert_dns_names", c.DNSNames,
			"cert_ip_addresses", c.IPAddresses, "cert_email_addresses", c.EmailAddresses,
			"cert_uris", c.URIs, "cert_sha256", c.SHA256)
	}
	return attrs
}

// checkSubmitHost applies server.tls_check_submithost: the host an accept says
// the command was run on has to be a DNS name or IP address of the verified
// client certificate. Without a certificate no host can be shown.
func (h *Handler) checkSubmitHost(accept *pb.AcceptMessage) error {
	if !h.config.Server.TLSCheckSubmitHost {
		return nil
	}
	var host string
	for _, info := range accept.GetInfoMsgs() {
		if info.GetKey() == "submithost" {
			host = info.GetStrval()
		}
	}
	cert := h.clientCertificate()
	if cert == nil {
		return fmt.Errorf("%w: no verified client certificate", errSubmitHostMismatch)
	}
	// VerifyHostname matches a name it cannot parse against the certificate's
	// names literally, which would let a wildcard name itself.
	if strings.Contains(host, "*") {
		return fmt.Errorf("%w: %q is not a host name", errSubmitHostMismatch, host)
	}
	if err := cert.VerifyHostname(host); err != nil {
		return fmt.Errorf("%w: %w", errSubmitHostMismatch, err)
	}
	return nil
}

// refuseSubmitHost is the answer to an accept that checkSubmitHost refused.
// Handle closes the connection after sending it.
func (h *Handler) refuseSubmitHost(err error) *pb.ServerMessage {
	slog.Warn("Refusing command", "error", eventlog.EscapeInvalidUTF8(err.Error()),
		"remote_addr", h.conn.RemoteAddr())
	return &pb.ServerMessage{Type: &pb.ServerMessage_Error{Error: errSubmitHostMismatch.Error()}}
}
