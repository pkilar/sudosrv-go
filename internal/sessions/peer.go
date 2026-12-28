// SPDX-License-Identifier: Apache-2.0
// Filename: internal/sessions/peer.go

package sessions

import (
	"errors"
	"slices"
)

// Peer is what the server itself knows about the far end of a connection.
// Nothing in it comes from a message.
type Peer struct {
	Address string `json:"address"`
	// Certificate is nil unless the TLS handshake verified a client
	// certificate.
	Certificate *PeerCertificate `json:"certificate,omitempty"`
}

// PeerCertificate is who a verified client certificate says its holder is. The
// name lists are sorted, so that two certificates naming the same things
// compare equal.
type PeerCertificate struct {
	Subject        string   `json:"subject"`
	DNSNames       []string `json:"dns_names,omitempty"`
	IPAddresses    []string `json:"ip_addresses,omitempty"`
	EmailAddresses []string `json:"email_addresses,omitempty"`
	URIs           []string `json:"uris,omitempty"`
	// SHA256 identifies a certificate that has no subject and none of the
	// names above, which would otherwise equal every other such certificate.
	SHA256 string `json:"sha256,omitempty"`
}

// ErrPeerMismatch refuses a restart from a client that cannot show it is the
// one that opened the session.
var ErrPeerMismatch = errors.New("the session was opened with another client certificate")

// MayResume reports why p may not resume a session that opened recorded, or
// nil if it may. A session opened with a verified certificate is resumed only
// with the same identity; a renewed certificate with the same subject and names
// is that identity. A session opened without one is not held to its address,
// which a client may legitimately change.
func (p Peer) MayResume(opened Peer) error {
	want, got := opened.Certificate, p.Certificate
	if want == nil {
		return nil
	}
	if got == nil || got.Subject != want.Subject || got.SHA256 != want.SHA256 ||
		!slices.Equal(got.DNSNames, want.DNSNames) || !slices.Equal(got.IPAddresses, want.IPAddresses) ||
		!slices.Equal(got.EmailAddresses, want.EmailAddresses) || !slices.Equal(got.URIs, want.URIs) {
		return ErrPeerMismatch
	}
	return nil
}
