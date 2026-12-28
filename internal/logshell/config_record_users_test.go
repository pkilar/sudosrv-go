package logshell

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// An entry that no account can ever match records nobody while looking like it
// records somebody, so the file is refused.
func TestRecordUsersEntryThatCanMatchNothingIsRefused(t *testing.T) {
	for _, entry := range []string{
		"%wheel", "%:domain admins", "+netgroup", "@admins", "user@example.com", `DOMAIN\user`,
		"ALL", "*", "adm*", "root ", " root", "ro ot", "\troot", "root\n", "root,alice", "root:0",
		"-alice", ".", "..", "a$b", "$", "/root",
		"00", "007", "0x0", "0X10", "0o7", "0b1", "1_000", "+0", "-1", "-0", "1.0 ",
		"4294967295", "4294967296", "99999999999999999999",
	} {
		body := "record_users: [root, " + strconv.Quote(entry) + "]\n"
		_, err := LoadUnchecked(writeConfig(t, body))
		if err == nil || !strings.Contains(err.Error(), "record_users: entry 2") ||
			!strings.Contains(err.Error(), strconv.Quote(entry)) ||
			!strings.Contains(err.Error(), "group and wildcard syntax is not supported") {
			t.Errorf("record_users entry %q: err = %v", entry, err)
		}
	}
	// Unquoted, YAML reads some of these as numbers. The text is what is judged.
	for _, body := range []string{"record_users: [00]\n", "record_users: [0x0]\n", "record_users:\n  - '%wheel'\n",
		"base: &b [ALL]\nrecord_users: *b\n"} {
		if _, err := LoadUnchecked(writeConfig(t, body)); err == nil {
			t.Errorf("%q loaded", body)
		}
	}
}

func TestRecordUsersAccountNamesAndUIDsLoad(t *testing.T) {
	entries := []string{
		"root", "alice", "Alice", "_apt", "systemd-network", "first.last", ".hidden", "user_1", "1password",
		"host01$", "a", "all", "nobody", "0", "1001", "4294967294",
	}
	quoted := make([]string, len(entries))
	for i, e := range entries {
		quoted[i] = strconv.Quote(e)
	}
	cfg, err := LoadUnchecked(writeConfig(t, "record_users: ["+strings.Join(quoted, ", ")+"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.RecordUsers, entries) {
		t.Errorf("record_users = %q", cfg.RecordUsers)
	}
	if _, err := LoadUnchecked(writeConfig(t, "record_users: [0, 1001, root]\n")); err != nil {
		t.Errorf("unquoted uids: %v", err)
	}
	if _, err := LoadUnchecked("../../examples/logsh.yaml"); err != nil {
		t.Errorf("the shipped example: %v", err)
	}
}

// A well formed name with no account here may be one a directory has, so it is
// a warning. Numbers need no account.
func TestRecordUsersNameWithoutAnAccountIsWarnedAbout(t *testing.T) {
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	warnings := func(t *testing.T, users, passwdPath string) []string {
		t.Helper()
		cfg, err := loadUnchecked(writeConfig(t, "record_users: "+users+"\n"), passwdPath)
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(cfg.Warnings(), func(w string) bool { return !strings.Contains(w, "record_users") })
	}
	got := warnings(t, "[root, alcie, 4242, alice, ldapuser]", passwd)
	if len(got) != 2 || !strings.HasPrefix(got[0], "record_users[alcie]: no such account") ||
		!strings.HasPrefix(got[1], "record_users[ldapuser]: no such account") {
		t.Errorf("warnings = %q", got)
	}
	if got := warnings(t, "[root, alice, 4242]", passwd); len(got) != 0 {
		t.Errorf("warnings = %q", got)
	}
	// Nothing can be said without the file.
	if got := warnings(t, "[alcie]", passwd+".missing"); len(got) != 0 {
		t.Errorf("warnings = %q", got)
	}
}
