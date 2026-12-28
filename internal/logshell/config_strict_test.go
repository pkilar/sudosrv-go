package logshell

import (
	"os"
	"strings"
	"testing"
)

// TestLoadRefusesAFileThatWouldSilentlyRecordNobody covers files that a
// lenient decode accepts, keeping the defaults and so recording nobody. Each
// must be refused, and say why.
func TestLoadRefusesAFileThatWouldSilentlyRecordNobody(t *testing.T) {
	const (
		empty    = "the file is empty or holds no settings"
		unset    = "record_users is not set"
		second   = "more than one YAML document"
		badEntry = "record_users: entry"
	)
	for _, tc := range []struct{ name, body, want string }{
		{"empty file", "", empty},
		{"blank lines", "\n\n  \n", empty},
		{"comments only", "# record_users: [root]\n", empty},
		{"document marker only", "---\n", empty},
		{"null document", "~\n", empty},

		{"misspelled key", "record_user: [root]\nfail_close: true\n", "field record_user not found"},
		{"misspelled key beside the right one", "record_users: [root]\nfail_close: false\n", "field fail_close not found"},
		{"wrong letter case", "Record_Users: [root]\n", "field Record_Users not found"},
		{"unknown key under server", "record_users: [root]\nserver:\n  log_server: [a]\n", "server.log_server is not a recognised config key"},
		{"unknown key under command_log", "record_users: [root]\ncommand_log:\n  enable: true\n", "field enable not found"},
		{"unknown key under force_command", "record_users: [root]\nforce_command:\n  route: {}\n", "field route not found"},
		{"unknown key in a route", "record_users: [root]\nforce_command:\n  routes:\n    rsync:\n      exec: [/usr/bin/rrsync]\n      records: false\n", "field records not found"},
		{"unknown key merged in", "base: &b {record_user: [root]}\n<<: *b\nrecord_users: [root]\n", "field base not found"},
		{"unknown key merged into server", "record_users: [root]\nserver:\n  <<: {log_server: [a]}\n", "log_server"},
		{"duplicate key", "record_users: [root]\nrecord_users: []\n", "already defined"},

		{"second document", "fail_closed: true\n---\nrecord_users: [root]\n", second},
		{"second document after a complete first", "record_users: [root]\n---\nrecord_users: []\n", second},
		{"trailing document marker", "record_users: [root]\n---\n", second},
		{"broken second document", "record_users: [root]\n---\n[\n", "did not find"},

		{"cut after the key", "fail_closed: true\nrecord_users:\n", unset},
		{"cut before the key", "fail_closed: true\n", unset},
		{"null list", "record_users: ~\n", unset},
		{"empty mapping", "{}\n", unset},
		{"cut after the dash", "record_users:\n  -\n", badEntry},
		{"null entry", "record_users: [~]\n", badEntry},
		{"empty name", "record_users: [\"\"]\n", badEntry},
		{"null beside a name", "record_users: [root, ~]\n", badEntry},
		{"a name instead of a list", "record_users: root\n", "cannot unmarshal"},
		{"a list instead of a mapping", "- root\n", "cannot unmarshal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.body)
			for entry, load := range map[string]func() (*Config, error){
				"Load":          func() (*Config, error) { return load(path, selfUID(t)) },
				"LoadUnchecked": func() (*Config, error) { return LoadUnchecked(path) },
			} {
				cfg, err := load()
				if err == nil {
					t.Fatalf("%s accepted %q with record_users %q", entry, tc.body, cfg.RecordUsers)
				}
				if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), path) {
					t.Errorf("%s error = %v, want it to name %s and say %q", entry, err, path, tc.want)
				}
			}
		})
	}
}

// TestLoadAcceptsAPolicyThatSaysWhatItMeans pins the files that must still
// load, including the ways of recording nobody on purpose.
func TestLoadAcceptsAPolicyThatSaysWhatItMeans(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		recordRoot bool
	}{
		{"nobody, on purpose", "record_users: []\n", false},
		{"nobody, spaced", "record_users: [ ]\nfail_closed: true\n", false},
		{"one account", "record_users: [root]\n", true},
		{"uid written as a number", "record_users: [0]\n", true},
		{"block list", "record_users:\n  - root\n", true},
		{"leading document marker", "---\nrecord_users: [root]\n", true},
		{"end of document marker", "record_users: [root]\n...\n", true},
		{"merged from an anchor", "command_log: &c {enabled: false}\n<<: {record_users: [root]}\n", true},
		{"empty sections", "record_users: [root]\nserver:\ncommand_log:\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := load(writeConfig(t, tc.body), selfUID(t))
			if err != nil {
				t.Fatalf("load(%q): %v", tc.body, err)
			}
			if got := cfg.ShouldRecord("root", 0); got != tc.recordRoot {
				t.Errorf("ShouldRecord(root) = %v, want %v", got, tc.recordRoot)
			}
		})
	}
}

// TestShippedExampleLoadsStrictly guards the file the packages and make install
// put at /etc/logsh/logsh.yaml.
func TestShippedExampleLoadsStrictly(t *testing.T) {
	const example = "../../examples/logsh.yaml"
	cfg, err := LoadUnchecked(example)
	if err != nil {
		t.Fatalf("LoadUnchecked(%s): %v", example, err)
	}
	if !cfg.ShouldRecord("root", 0) {
		t.Errorf("the example records %q, not root", cfg.RecordUsers)
	}
	// Commented-out settings are the ones an operator switches on; the file
	// must still be one document.
	data, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "\n---") {
		t.Errorf("%s holds a document separator", example)
	}
}
