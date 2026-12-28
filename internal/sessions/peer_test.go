// SPDX-License-Identifier: Apache-2.0
// Filename: internal/sessions/peer_test.go
package sessions

import (
	"errors"
	"testing"
)

func TestPeerMayResume(t *testing.T) {
	cert := func(change func(*PeerCertificate)) Peer {
		c := &PeerCertificate{
			Subject: "CN=web1", DNSNames: []string{"web1"}, IPAddresses: []string{"10.0.0.1"},
			EmailAddresses: []string{"a@web1"}, URIs: []string{"spiffe://web1"},
		}
		change(c)
		return Peer{Address: "10.0.0.1:1000", Certificate: c}
	}
	same := cert(func(*PeerCertificate) {})
	cases := map[string]struct {
		opened, resuming Peer
		allowed          bool
	}{
		"same identity from elsewhere": {same, Peer{Address: "10.0.0.2:2", Certificate: same.Certificate}, true},
		"subject":                      {same, cert(func(c *PeerCertificate) { c.Subject = "CN=web2" }), false},
		"DNS name":                     {same, cert(func(c *PeerCertificate) { c.DNSNames = []string{"web2"} }), false},
		"IP address":                   {same, cert(func(c *PeerCertificate) { c.IPAddresses = nil }), false},
		"email":                        {same, cert(func(c *PeerCertificate) { c.EmailAddresses = nil }), false},
		"URI":                          {same, cert(func(c *PeerCertificate) { c.URIs = []string{"spiffe://web2"} }), false},
		"fingerprint":                  {same, cert(func(c *PeerCertificate) { c.SHA256 = "aa" }), false},
		"no certificate":               {same, Peer{Address: same.Address}, false},
		"opened without, other address": {
			Peer{Address: "10.0.0.1:1"}, Peer{Address: "10.9.9.9:2"}, true},
		"opened without, now with": {Peer{Address: "10.0.0.1:1"}, same, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := tc.resuming.MayResume(tc.opened)
			if tc.allowed != (err == nil) || (err != nil && !errors.Is(err, ErrPeerMismatch)) {
				t.Errorf("MayResume = %v, want allowed %v", err, tc.allowed)
			}
		})
	}
}
