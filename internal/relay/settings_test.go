// SPDX-License-Identifier: Apache-2.0
package relay

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"sudosrv/internal/config"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestSettingWarnings(t *testing.T) {
	const (
		unverified = "tls_skip_verify is enabled"
		plaintext  = "relay.use_tls is off"
		noRetries  = "reconnect_attempts is 0"
	)
	plain := func(host string) config.RelayConfig {
		return config.RelayConfig{UpstreamHost: host, ReconnectAttempts: -1}
	}
	cases := map[string]struct {
		cfg  config.RelayConfig
		want []string
	}{
		"verified TLS":     {cfg: config.RelayConfig{UpstreamHost: "logs.example.com:30344", UseTLS: true, ReconnectAttempts: -1}},
		"unverified TLS":   {cfg: config.RelayConfig{UpstreamHost: "logs.example.com:30344", UseTLS: true, TLSSkipVerify: true, ReconnectAttempts: -1}, want: []string{unverified}},
		"skip without TLS": {cfg: config.RelayConfig{UpstreamHost: "127.0.0.1:30343", TLSSkipVerify: true, ReconnectAttempts: -1}},
		"no retries":       {cfg: config.RelayConfig{UpstreamHost: "127.0.0.1:30343"}, want: []string{noRetries}},
		"a few retries":    {cfg: config.RelayConfig{UpstreamHost: "127.0.0.1:30343", ReconnectAttempts: 3}},
		"everything": {
			cfg:  config.RelayConfig{UpstreamHost: "10.0.0.1:30344", UseTLS: true, TLSSkipVerify: true},
			want: []string{unverified, noRetries},
		},

		"loopback IPv4":         {cfg: plain("127.0.0.1:30343")},
		"other loopback IPv4":   {cfg: plain("127.8.9.10:30343")},
		"loopback IPv6":         {cfg: plain("[::1]:30343")},
		"mapped loopback":       {cfg: plain("[::ffff:127.0.0.1]:30343")},
		"localhost":             {cfg: plain("localhost:30343")},
		"localhost, rooted":     {cfg: plain("LocalHost.:30343")},
		"no host":               {cfg: plain(":30343")},
		"unspecified":           {cfg: plain("0.0.0.0:30343")},
		"private address":       {cfg: plain("10.0.0.1:30343"), want: []string{plaintext}},
		"public IPv6":           {cfg: plain("[2001:db8::1]:30343"), want: []string{plaintext}},
		"a name":                {cfg: plain("logs.example.com:30343"), want: []string{plaintext}},
		"a name like loopback":  {cfg: plain("127.0.0.1.example.com:30343"), want: []string{plaintext}},
		"a name like localhost": {cfg: plain("localhost.example.com:30343"), want: []string{plaintext}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			logs := &lockedBuffer{}
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			LogSettingWarnings(&tc.cfg)

			text := logs.String()
			if got := strings.Count(text, "level=WARN"); got != len(tc.want) {
				t.Errorf("%d warnings, want %d:\n%s", got, len(tc.want), text)
			}
			for _, want := range tc.want {
				if !strings.Contains(text, want) {
					t.Errorf("no warning holds %q:\n%s", want, text)
				}
			}
		})
	}
}
