package logshell

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// git-shell runs ~/git-shell-commands/<name>, which the user writes. A route to
// it is recorded unless the administrator says otherwise, so what is typed into
// whatever it finds there is in the record.
func TestRouteToGitShellIsRecorded(t *testing.T) {
	const gitShell = "/usr/bin/git-shell"
	if _, err := os.Stat(gitShell); err != nil {
		t.Skip("no git-shell")
	}
	quicken(t)
	home := t.TempDir()
	commands := filepath.Join(home, "git-shell-commands")
	if err := os.Mkdir(commands, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(commands, "git-shell"), []byte("#!/bin/sh\nexec /bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	target := ForceCommandConfig{Routes: map[string]Route{"git-shell": {Command: gitShell}}}.Resolve("git-shell")
	cfg := spooledConfig(t)
	marker := filepath.Join(t.TempDir(), "ran")
	std, in, out, errOut := noTerminal(t, false)
	readOut, readErr := out.collect(), errOut.collect()
	go func() {
		_, _ = io.WriteString(in.peer, "echo typed-$((6*7)); : >"+marker+"\n")
		_ = in.peer.Close()
	}()
	if _, err := RunNonInteractive(t.Context(), RunSpec{
		Config: cfg, Std: std, ShellPath: target.Path,
		Invocation: Invocation{Name: "git-shell", Args: target.Args},
		Unrecorded: target.Unrecorded,
	}); err != nil {
		t.Log(err) // the log server is unreachable
	}
	readOut()
	readErr()

	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the shell behind git-shell did not run: %v", err)
	}
	var typed, shown strings.Builder
	for _, msg := range readJournal(t, cfg.Server.JournalDirectory).messages {
		typed.Write(msg.GetStdinBuf().GetData())
		shown.Write(msg.GetStdoutBuf().GetData())
	}
	if !strings.Contains(typed.String(), "typed-") || !strings.Contains(shown.String(), "typed-42") {
		t.Errorf("recorded stdin %q and stdout %q", typed.String(), shown.String())
	}
}

// loadBody loads a configuration file holding body.
func loadBody(t *testing.T, body string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "logsh.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadUnchecked(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// What record: false does is carried from the file to the resolved target.
func TestRouteRecordSetting(t *testing.T) {
	cfg := loadBody(t, "record_users: [root]\nforce_command:\n  routes:\n"+
		"    unset:\n      exec: [/bin/cat]\n"+
		"    on:\n      command: /bin/cat\n      record: true\n"+
		"    off:\n      command: /bin/cat\n      record: false\n"+
		"    off-exec:\n      exec: [/bin/cat]\n      record: false\n")
	for command, unrecorded := range map[string]bool{
		"unset": false, "on": false, "off x": true, "/opt/off-exec": true,
		// Nothing but a match sets a session's streams aside.
		"off;": false, "other": false, "": false,
	} {
		if got := cfg.ForceCommand.Resolve(command).Unrecorded; got != unrecorded {
			t.Errorf("Resolve(%q).Unrecorded = %v, want %v", command, got, unrecorded)
		}
	}
}

// -validate says when record: false has been set on something a user could use
// to run anything else unrecorded.
func TestUnrecordedRouteWarnings(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	writable := filepath.Join(dir, "transfer")
	if err := os.WriteFile(writable, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	const single = "/usr/bin/cat" // root's, in directories of root's
	off := new(false)
	for name, tc := range map[string]struct {
		route Route
		want  []string
	}{
		"single-purpose program": {Route{Exec: []string{single}, Record: off}, nil},
		"shell":                  {Route{Command: "/bin/sh", Record: off}, []string{"a shell"}},
		"git-shell":              {Route{Command: "/usr/bin/git-shell", Record: off}, []string{"a shell"}},
		"writable directory":     {Route{Exec: []string{writable}, Record: off}, []string{"can be written"}},
		"missing in a writable directory": {
			Route{Exec: []string{filepath.Join(dir, "absent")}, Record: off}, []string{"can be written"},
		},
		"recorded shell":  {Route{Command: "/bin/sh"}, nil},
		"recorded anyhow": {Route{Exec: []string{writable}, Record: new(true)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.ForceCommand.Routes = map[string]Route{"x": tc.route}
			got := cfg.routeWarnings()
			if len(got) != len(tc.want) {
				t.Fatalf("warnings = %q, want %d", got, len(tc.want))
			}
			for i, want := range tc.want {
				if !strings.Contains(got[i], want) || !strings.Contains(got[i], "record: false") {
					t.Errorf("warning = %q, want it to say %q", got[i], want)
				}
			}
			if all := strings.Join(cfg.Warnings(), "\n"); len(got) > 0 && !strings.Contains(all, got[0]) {
				t.Errorf("Warnings does not include %q", got[0])
			}
		})
	}
}

// The shipped file configures no route, and there is none built in. The ones it
// offers are recorded once uncommented, except the SFTP server, which says so.
func TestExampleRoutes(t *testing.T) {
	raw, err := os.ReadFile("../../examples/logsh.yaml")
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if routes := loadBody(t, body).ForceCommand.Routes; len(routes) != 0 {
		t.Errorf("the example configures routes: %v", routes)
	}
	if routes := DefaultConfig().ForceCommand.Routes; len(routes) != 0 {
		t.Errorf("there are built-in routes: %v", routes)
	}
	for _, line := range []string{
		"internal-sftp:\n", "  exec: [/usr/libexec/openssh/sftp-server, -l, INFO]\n", "  record: false\n",
		"rsync:\n", "  exec: [/usr/bin/rrsync, -no-del, /srv]\n",
		"git-shell:\n", "  command: /usr/bin/git-shell\n",
	} {
		commented := "    # " + line
		if !strings.Contains(body, commented) {
			t.Fatalf("the example no longer has %q", commented)
		}
		body = strings.Replace(body, commented, "    "+line, 1)
	}
	routes := loadBody(t, body).ForceCommand
	for command, unrecorded := range map[string]bool{"internal-sftp": true, "rsync --server": false, "git-shell": false} {
		if target := routes.Resolve(command); !target.Routed() || target.Unrecorded != unrecorded {
			t.Errorf("Resolve(%q): routed %v, unrecorded %v", command, target.Routed(), target.Unrecorded)
		}
	}
}
