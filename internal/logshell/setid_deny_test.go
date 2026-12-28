package logshell

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// command_log_setid: deny. Nothing is ever let go, so a set-id program runs
// without its privilege and every command has its record.

func TestDenyRunsSetIDProgramsWithoutPrivilege(t *testing.T) {
	probe := privilegedProbe(t)
	line := strings.Join(probe, " ")
	for name, script := range map[string]string{
		"child of the shell":    line + "; /bin/echo after",
		"shell replaces itself": "/bin/echo after; exec " + line,
		"through env":           "env " + line + "; /bin/echo after",
		"a background job":      "set -m; " + line + " & wait; /bin/echo after",
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", "-c", script)
			cmd.Env = append(os.Environ(), "LC_ALL=C")
			run := runTracedSetID(t, SetIDDeny, cmd)
			if strings.Contains(run.output, "Last password change") {
				t.Fatalf("the program kept its privilege: %q", run.output)
			}
			lost := run.ranAs(resolved(t, probe[0]))
			if len(lost) != 1 || !strings.HasSuffix(lost[0].Unprivileged, "program: executed while traced") {
				t.Errorf("want one record of %s without privilege:%s", probe[0], run.dump())
			}
			if len(run.unfollowed()) != 0 || len(summaries(run)) != 0 {
				t.Errorf("something was let go:%s", run.dump())
			}
			if !run.ran("after") {
				t.Errorf("not recorded:%s", run.dump())
			}
		})
	}
}

// What a failed exec and a new user namespace do under release has no
// counterpart: the process is never out of sight.
func TestDenyKeepsEveryCommandAfterAFailedExec(t *testing.T) {
	sudo := lookSetuidSudo(t)
	script := scriptFile(t, failingExec(sudo)+"set -m; /bin/echo at-once; "+sudo+" -V; /bin/echo after-sudo")
	run := runTracedSetID(t, SetIDDeny, exec.Command(bashPath(t), "--norc", "--noprofile", script))
	for _, marker := range []string{"at-once", "after-sudo"} {
		if !run.ran(marker) {
			t.Errorf("%s not recorded:%s", marker, run.dump())
		}
	}
	exe := resolved(t, sudo)
	lost := func(e ExecEvent) bool { return e.Exe == exe && e.Unprivileged != "" }
	if !slices.ContainsFunc(run.events, lost) || len(run.unfollowed())+len(run.failed()) != 0 {
		t.Errorf("records:%s", run.dump())
	}
}

func TestCommandLogSetIDSetting(t *testing.T) {
	if got := DefaultConfig().CommandLogSetID; got != SetIDRelease {
		t.Errorf("default = %q", got)
	}
	load := func(yaml string) (*Config, error) {
		path := scriptFile(t, "record_users: [root]\n"+yaml)
		return LoadUnchecked(path)
	}
	for yaml, want := range map[string]string{
		"": SetIDRelease, "command_log_setid: release": SetIDRelease, "command_log_setid: deny": SetIDDeny,
	} {
		cfg, err := load(yaml)
		if err != nil || cfg.CommandLogSetID != want {
			t.Errorf("%q: %v, %+v", yaml, err, cfg)
		}
	}
	for _, yaml := range []string{
		"command_log_setid: Deny", "command_log_setid: refuse",
		// A typo is refused also while there is no command log for it to act on.
		"command_log_setid: denied\ncommand_log: {enabled: false}",
	} {
		if _, err := load(yaml); err == nil || !strings.Contains(err.Error(), "command_log_setid") {
			t.Errorf("%q: error = %v", yaml, err)
		}
	}
}

func TestSetIDNoticeSaysWhichModeIsInForce(t *testing.T) {
	cfg := DefaultConfig()
	if got := cfg.SetIDNotice(); got != "" {
		t.Errorf("without a command log: %q", got)
	}
	cfg.CommandLog.Enabled = true
	for _, tc := range []struct {
		setid    string
		required bool
		want     []string
	}{
		{"", false, []string{`"release"`, "not in the command log"}},
		{SetIDRelease, true, []string{`"release"`}},
		{SetIDDeny, false, []string{`"deny"`, "without privilege", "required is false"}},
		{SetIDDeny, true, []string{`"deny"`, "without privilege"}},
	} {
		cfg.CommandLogSetID, cfg.CommandLog.Required = tc.setid, tc.required
		got := cfg.SetIDNotice()
		for _, want := range tc.want {
			if !strings.Contains(got, want) {
				t.Errorf("%q, required %v: notice %q lacks %q", tc.setid, tc.required, got, want)
			}
		}
		if tc.required && strings.Contains(got, "required is false") {
			t.Errorf("notice = %q", got)
		}
	}
}

// The record of letting go names the file in FOLLOW and has no EXE, which would
// read as the program having run.
func TestCommandLogDoesNotSayALetGoProgramRan(t *testing.T) {
	cl := newCaptureLog(t)
	r := &releasedExec{privilege: "setuid", target: "/usr/bin/su",
		ev: ExecEvent{PID: 7, Exe: "/usr/bin/su", Argv: []string{"su", "-"}}}
	cl.Exec(r.letGo(false))
	cl.Exec(r.failed())
	cl.Exec(ExecEvent{Summary: "one let go"})
	got := cl.records()
	// Nor does the text need escaping in its field.
	if strings.Contains(got[0], "EXE=") || strings.Contains(got[0], "#0") ||
		!strings.Contains(got[0], "FOLLOW=let go before an exec of the setuid program /usr/bin/su. Whether ") {
		t.Errorf("record of letting go = %q", got[0])
	}
	if !strings.Contains(got[1], "EXE=/usr/bin/su ; EXEC=failed, setuid program: it did not run, and tracing resumed") {
		t.Errorf("record of a failed exec = %q", got[1])
	}
	if !strings.Contains(got[2], "EVENT=summary ; MSG=one let go") || strings.Contains(got[2], "PID=") {
		t.Errorf("summary = %q", got[2])
	}
}
