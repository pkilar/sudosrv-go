// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/runtimeenv.go
package logshell

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// runtimeEnvironment names the variables that configure the Go runtime of a
// process, or how it resolves names. logsh runs with the environment of the
// person it records, who must not choose either: GODEBUG alone can make every
// handshake with the log server fail. LOCALDOMAIN, RES_OPTIONS and HOSTALIASES
// matter only to a build that uses the C resolver, not to the static one that
// is packaged; there they choose what a short server name resolves to.
var runtimeEnvironment = []string{
	"GODEBUG", "GOGC", "GOMAXPROCS", "GOMEMLIMIT", "GOTRACEBACK",
	"HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS",
}

// heldMark takes the place of the first byte of a name in runtimeEnvironment, to
// carry the entry into the new process without it taking effect there. The
// environment stays the same size: the recorded user could make a longer one
// more than exec accepts.
const heldMark = "%"

// selfExecutable is the running binary, whatever has happened to its path.
var selfExecutable = "/proc/self/exe"

// heldEnvironment holds the user's "NAME=value" entries that this process was
// started without. They are never put back into its environment, where GODEBUG
// would take effect again.
var heldEnvironment []string

// UserEnvironment is the environment to give what is run for the user: the one
// logsh was started with.
func UserEnvironment() []string {
	return append(os.Environ(), heldEnvironment...)
}

// HoldRuntimeEnvironment makes sure that the user's environment does not
// configure this process. The runtime reads it before main, so where one of the
// variables is set the process executes itself again without them, under the
// same arguments; that does not return. In the process so started it takes the
// values aside, for UserEnvironment.
//
// Where it cannot execute itself again, it takes the variables out of the
// running process and returns an error. Most of GODEBUG follows the environment
// at run time; what only the start of a process reads stays in force.
//
// It has to be called before anything else, while nothing else reads the
// environment.
func HoldRuntimeEnvironment() error {
	env := os.Environ()
	if slices.ContainsFunc(env, isRuntimeSetting) {
		clean := make([]string, 0, len(env))
		for _, kv := range env {
			switch _, held := heldSetting(kv); {
			case isRuntimeSetting(kv):
				clean = append(clean, heldMark+kv[1:])
			case !held: // one the user set must not replace the real one
				clean = append(clean, kv)
			}
		}
		err := syscall.Exec(selfExecutable, os.Args, clean) // #nosec G204 G702 -- this program, with its own arguments
		err = fmt.Errorf("start again without the user's runtime settings: %w", err)
		for _, kv := range env {
			if isRuntimeSetting(kv) {
				err = errors.Join(err, hold(kv, kv))
			}
		}
		return err
	}

	restarted := false
	for _, carried := range env {
		kv, held := heldSetting(carried)
		if !held {
			continue
		}
		if err := hold(carried, kv); err != nil {
			return err
		}
		restarted = true
	}
	if restarted {
		// Executing /proc/self/exe named the process "exe".
		name := filepath.Base(strings.TrimPrefix(os.Args[0], "-"))
		if err := os.WriteFile("/proc/self/comm", []byte(name), 0); err != nil {
			return fmt.Errorf("name the process %q: %w", name, err)
		}
	}
	return nil
}

// hold takes the entry carried out of the environment and keeps kv, what the
// user set, for UserEnvironment.
func hold(carried, kv string) error {
	name, _, _ := strings.Cut(carried, "=")
	if err := os.Unsetenv(name); err != nil {
		return fmt.Errorf("clear %s: %w", name, err)
	}
	heldEnvironment = append(heldEnvironment, kv)
	return nil
}

// heldSetting reports whether an environment entry carries one of
// runtimeEnvironment into a new process, and returns the entry as the user set
// it.
func heldSetting(carried string) (string, bool) {
	rest, ok := strings.CutPrefix(carried, heldMark)
	if !ok {
		return "", false
	}
	for _, name := range runtimeEnvironment {
		if value, ok := strings.CutPrefix(rest, name[1:]+"="); ok {
			return name + "=" + value, true
		}
	}
	return "", false
}

// isRuntimeSetting reports whether an environment entry sets one of
// runtimeEnvironment.
func isRuntimeSetting(kv string) bool {
	name, _, ok := strings.Cut(kv, "=")
	return ok && slices.Contains(runtimeEnvironment, name)
}
