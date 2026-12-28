package logshell

import (
	"math"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A certificate names somebody only for a session that starts while it is valid,
// and the record says what validity it claimed either way.
func TestCertificateValidityDecidesWhoIsNamed(t *testing.T) {
	f := newCertFactory(t)
	cfg := caConfig(t, pubLine(f.ca))
	now := time.Now().Truncate(time.Second)
	stamp := func(at time.Time) string { return at.UTC().Format(time.RFC3339) }
	window := func(after, before uint64) *ssh.Certificate {
		return f.make(now, func(c *ssh.Certificate) { c.ValidAfter, c.ValidBefore = after, before }, nil)
	}
	unix := func(d time.Duration) uint64 { return uint64(now.Add(d).Unix()) }

	for name, tc := range map[string]struct {
		cert          *ssh.Certificate
		refused       string
		after, before string
	}{
		"valid": {window(unix(-time.Hour), unix(time.Hour)), "",
			stamp(now.Add(-time.Hour)), stamp(now.Add(time.Hour))},
		"valid from this second": {window(unix(0), unix(time.Hour)), "",
			stamp(now), stamp(now.Add(time.Hour))},
		"unbounded": {window(0, ssh.CertTimeInfinity), "", "always", "forever"},
		"expired a year ago": {window(unix(-366*24*time.Hour), unix(-365*24*time.Hour)), "expired",
			stamp(now.Add(-366 * 24 * time.Hour)), stamp(now.Add(-365 * 24 * time.Hour))},
		"expiring this second": {window(unix(-time.Hour), unix(0)), "expired",
			stamp(now.Add(-time.Hour)), stamp(now)},
		"expired at the epoch": {window(0, 0), "expired", "always", "1970-01-01T00:00:00Z"},
		"not yet valid": {window(unix(time.Hour), unix(2*time.Hour)), "not yet valid",
			stamp(now.Add(time.Hour)), stamp(now.Add(2 * time.Hour))},
		"valid from the far future": {window(math.MaxInt64, ssh.CertTimeInfinity), "not yet valid",
			"9223372036854775807", "forever"},
		"a start beyond any time": {window(math.MaxUint64, ssh.CertTimeInfinity), "not yet valid",
			"18446744073709551615", "forever"},
	} {
		t.Run(name, func(t *testing.T) {
			user, values, err := attributed(t, cfg, tc.cert)
			prefix := "logsh_cert_"
			if tc.refused == "" {
				if err != nil || user != "person" || values["logsh_auth_method"] != AuthMethodCert {
					t.Fatalf("err = %v, submituser = %q, record = %v", err, user, values)
				}
			} else {
				prefix = "logsh_unverified_cert_"
				assertNamesNobody(t, user, values, err)
				if err == nil || !strings.Contains(err.Error(), tc.refused) {
					t.Errorf("err = %v, want %q", err, tc.refused)
				}
			}
			for key, want := range map[string]string{"valid_after": tc.after, "valid_before": tc.before, "serial": "9"} {
				if got := values[prefix+key]; got != want {
					t.Errorf("%s%s = %q, want %q", prefix, key, got, want)
				}
			}
		})
	}
}

// A plain key has no validity to record.
func TestPlainKeyRecordsNoValidity(t *testing.T) {
	for _, m := range authInfoMessages(AuthInfo{Method: AuthMethodKey, KeyFingerprint: "SHA256:x"}) {
		if strings.Contains(m.Key, "valid_") {
			t.Errorf("sent %s", m.Key)
		}
	}
}
