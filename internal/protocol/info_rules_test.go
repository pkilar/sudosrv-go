// SPDX-License-Identifier: Apache-2.0
// Filename: internal/protocol/info_rules_test.go
package protocol_test

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"

	"sudosrv/internal/logshell"
	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

func str(key, value string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strval{Strval: value}}
}

func num(key string, value int64) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Numval{Numval: value}}
}

func strs(key string, values ...string) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Strlistval{
		Strlistval: &pb.InfoMessage_StringList{Strings: values},
	}}
}

func nums(key string, values ...int64) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Numlistval{
		Numlistval: &pb.InfoMessage_NumberList{Numbers: values},
	}}
}

// sudoInfo is the info list sudo sends for a command (plugins/sudoers/log_client.c,
// fmt_info_messages), with an environment of envSize variables.
func sudoInfo(envSize int) []*pb.InfoMessage {
	env := make([]string, envSize)
	for i := range env {
		env[i] = "VARIABLE_" + strconv.Itoa(i) + "=" + strings.Repeat("v", 80)
	}
	return []*pb.InfoMessage{
		num("columns", 80), str("command", "/usr/bin/id"), num("lines", 24),
		strs("runargv", "id", "-u"), str("runchroot", "/"), str("runcwd", "/root"),
		strs("runenv", env...), num("rungid", 0), str("rungroup", "root"),
		num("runuid", 0), str("runuser", "root"), str("source", "/etc/sudoers:1:2"),
		str("submitcwd", "/home/alice"), strs("submitenv", env...),
		str("submitgroup", "alice"), str("submithost", "web1"),
		str("submituser", "alice"), str("ttyname", "/dev/pts/0"),
	}
}

// with is sudoInfo with every entry of a key in extra replaced by extra's.
func with(extra ...*pb.InfoMessage) []*pb.InfoMessage {
	replaced := map[string]bool{}
	for _, info := range extra {
		replaced[info.GetKey()] = true
	}
	var out []*pb.InfoMessage
	for _, info := range sudoInfo(1) {
		if !replaced[info.GetKey()] {
			out = append(out, info)
		}
	}
	return append(out, extra...)
}

func without(key string) []*pb.InfoMessage {
	out := with(str(key, ""))
	return out[:len(out)-1]
}

// padded is sudoInfo filled up to n entries with keys nothing reads.
func padded(n int) []*pb.InfoMessage {
	info := sudoInfo(1)
	for i := len(info); i < n; i++ {
		info = append(info, str("extra_"+strconv.Itoa(i), "x"))
	}
	return info
}

var eventTime = &pb.TimeSpec{TvSec: 1700000000}

// eventMessages builds each message that carries an info list.
func eventMessages(at *pb.TimeSpec, info []*pb.InfoMessage) map[string]*pb.ClientMessage {
	return map[string]*pb.ClientMessage{
		"accept": {Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
			SubmitTime: at, ExpectIobufs: true, InfoMsgs: info,
		}}},
		"event accept": {Type: &pb.ClientMessage_AcceptMsg{AcceptMsg: &pb.AcceptMessage{
			SubmitTime: at, InfoMsgs: info,
		}}},
		"reject": {Type: &pb.ClientMessage_RejectMsg{RejectMsg: &pb.RejectMessage{
			SubmitTime: at, Reason: "no", InfoMsgs: info,
		}}},
		"alert": {Type: &pb.ClientMessage_AlertMsg{AlertMsg: &pb.AlertMessage{
			AlertTime: at, Reason: "no", InfoMsgs: info,
		}}},
	}
}

func requireRefused(t *testing.T, at *pb.TimeSpec, info []*pb.InfoMessage, cause string) {
	t.Helper()
	for name, msg := range eventMessages(at, info) {
		for _, open := range []protocol.SessionKind{protocol.NoSession, protocol.IOSession, protocol.EventSession} {
			err := protocol.ValidateClientMessage(msg, open)
			if err == nil || !strings.Contains(err.Error(), cause) {
				t.Errorf("%s with session kind %d: error = %v, want one naming %q", name, open, err, cause)
			}
		}
	}
}

func requireAccepted(t *testing.T, at *pb.TimeSpec, info []*pb.InfoMessage) {
	t.Helper()
	for name, msg := range eventMessages(at, info) {
		if err := protocol.ValidateClientMessage(msg, protocol.NoSession); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}

func TestRepeatedInfoKeysAreRefused(t *testing.T) {
	for name, repeat := range map[string]*pb.InfoMessage{
		"same value":      str("command", "/usr/bin/id"),
		"another value":   str("command", "/bin/true"),
		"an empty value":  str("command", ""),
		"another type":    strs("command", "/bin/true"),
		"no value":        {Key: "command"},
		"of an unknown":   str("logsh_session", "b"),
		"of an empty key": str("", "b"),
	} {
		t.Run(name, func(t *testing.T) {
			info := append(with(str("logsh_session", "a"), str("", "a")), repeat)
			requireRefused(t, eventTime, info, "sent twice")
		})
	}
}

// A value of the wrong type under one of these keys would reach log.json, and
// sudoreplay then gives up on the file and leaves the session out of its list.
// As in C, the entry is left out of the record and the message is taken, unless
// the key is one a record cannot do without.
func TestKnownInfoKeyOfTheWrongTypeIsNotRecorded(t *testing.T) {
	variants := map[string]func(string) *pb.InfoMessage{
		"a string":            func(k string) *pb.InfoMessage { return str(k, "1") },
		"a number":            func(k string) *pb.InfoMessage { return num(k, 1) },
		"a list of strings":   func(k string) *pb.InfoMessage { return strs(k, "1") },
		"a list of numbers":   func(k string) *pb.InfoMessage { return nums(k, 1) },
		"no value":            func(k string) *pb.InfoMessage { return &pb.InfoMessage{Key: k} },
		"an empty number set": func(k string) *pb.InfoMessage { return nums(k) },
	}
	for want, keys := range map[string][]string{
		"a string": {
			"command", "runchroot", "runcwd", "rungroup", "runuser", "source",
			"submitcwd", "submitgroup", "submithost", "submituser", "ttyname",
		},
		"a number":          {"columns", "lines", "rungid", "runuid"},
		"a list of strings": {"runargv", "runenv", "runenv_override", "submitenv"},
	} {
		for _, key := range keys {
			for sent, value := range variants {
				if sent == want {
					continue
				}
				t.Run(key+" as "+sent, func(t *testing.T) {
					info := with(value(key))
					switch {
					case slices.Contains([]string{"submituser", "submithost", "runuser", "command"}, key):
						requireRefused(t, eventTime, info, "missing required field: "+key)
						return
					case key == "runargv":
						requireIOAcceptRefusedForRunargv(t, info)
					default:
						requireAccepted(t, eventTime, info)
					}
					requireNotRecorded(t, info, key)
				})
			}
		}
	}
}

func TestServerOwnedInfoKeysAreRefused(t *testing.T) {
	for _, key := range []string{
		"alert_time", "dumped_core", "event_type", "exit_value", "expect_iobufs",
		"iolog_file", "iolog_offset", "iolog_path", "peeraddr", "reason",
		"received_at", "run_time", "server_compressed", "server_log_id", "server_peer", "server_time", "signal",
		"submit_time", "timestamp", "type", "uuid",
	} {
		for kind, value := range map[string]*pb.InfoMessage{
			"string": str(key, "x"), "number": num(key, 0), "list": strs(key, "x"),
			"numbers": nums(key, 0), "nothing": {Key: key},
		} {
			t.Run(key+"/"+kind, func(t *testing.T) {
				requireRefused(t, eventTime, with(value), "set by the server")
			})
		}
	}
}

// A number out of its key's range is left out of the record, as C's evlog_new
// leaves it out, and the message is taken.
func TestInfoNumberRanges(t *testing.T) {
	const uintMax = math.MaxUint32
	for _, tc := range []struct {
		key       string
		low, high int64
	}{
		{"lines", 1, math.MaxInt32},
		{"columns", 1, math.MaxInt32},
		{"runuid", 0, uintMax - 1},
		{"rungid", 0, uintMax - 1},
	} {
		t.Run(tc.key, func(t *testing.T) {
			for _, v := range []int64{tc.low, tc.high} {
				info := with(num(tc.key, v))
				requireAccepted(t, eventTime, info)
				if got, ok := protocol.InfoMsgsToMap(info)[tc.key]; !ok || got != v {
					t.Errorf("%s %d recorded as %v (present %t)", tc.key, v, got, ok)
				}
			}
			for _, v := range []int64{math.MinInt64, tc.low - 1, tc.high + 1, math.MaxInt64} {
				info := with(num(tc.key, v))
				requireAccepted(t, eventTime, info)
				requireNotRecorded(t, info, tc.key)
			}
		})
	}
}

func TestInfoListShapeIsBounded(t *testing.T) {
	t.Run("entries", func(t *testing.T) {
		requireAccepted(t, eventTime, padded(1024))
		requireRefused(t, eventTime, padded(1025), "1025 info entries")
	})
	t.Run("key length", func(t *testing.T) {
		requireAccepted(t, eventTime, with(str(strings.Repeat("k", 255), "v")))
		requireRefused(t, eventTime, with(str(strings.Repeat("k", 256), "v")), "info key is 256 bytes")
	})
	// sudoreplay's parser ends a name at a NUL, so each of these would be read
	// as the key before it, past the rules for that key.
	t.Run("NUL in a key", func(t *testing.T) {
		for _, key := range []string{"columns\x00x", "exit_value\x00", "\x00", "harmless\x00"} {
			requireRefused(t, eventTime, with(str(key, "v")), "NUL byte")
		}
	})
}

func TestEventTimesMustBeNormalised(t *testing.T) {
	for name, at := range map[string]*pb.TimeSpec{
		"negative seconds":     {TvSec: -1},
		"least seconds":        {TvSec: math.MinInt64},
		"negative nanoseconds": {TvNsec: -1},
		"a whole second":       {TvNsec: 1e9},
	} {
		t.Run(name, func(t *testing.T) {
			for kind, msg := range eventMessages(at, sudoInfo(1)) {
				field := "submit_time"
				if kind == "alert" {
					field = "alert_time"
				}
				err := protocol.ValidateClientMessage(msg, protocol.NoSession)
				if err == nil || !strings.Contains(err.Error(), "invalid "+field) {
					t.Errorf("%s: error = %v, want an invalid %s", kind, err, field)
				}
			}
		})
	}
	requireAccepted(t, &pb.TimeSpec{}, sudoInfo(1))
	requireAccepted(t, &pb.TimeSpec{TvSec: math.MaxInt64, TvNsec: 1e9 - 1}, sudoInfo(1))
}

// sudo_logsrvd 1.9.17p2 crashes on an I/O session without runargv, and only on
// that: a relay must not be able to send it one.
func TestIOSessionNeedsRunargv(t *testing.T) {
	messages := eventMessages(eventTime, without("runargv"))
	err := protocol.ValidateClientMessage(messages["accept"], protocol.NoSession)
	if err == nil || !strings.Contains(err.Error(), "runargv") {
		t.Errorf("I/O accept without runargv: error = %v", err)
	}
	for name, open := range map[string]protocol.SessionKind{
		"accept": protocol.IOSession, "event accept": protocol.NoSession,
		"reject": protocol.NoSession, "alert": protocol.NoSession,
	} {
		if err := protocol.ValidateClientMessage(messages[name], open); err != nil {
			t.Errorf("%s with session kind %d refused: %v", name, open, err)
		}
	}
	// An empty list is no argument vector either.
	messages = eventMessages(eventTime, with(strs("runargv")))
	err = protocol.ValidateClientMessage(messages["accept"], protocol.NoSession)
	if err == nil || !strings.Contains(err.Error(), "runargv") {
		t.Errorf("I/O accept with an empty runargv: error = %v", err)
	}
}

func TestWhatClientsSendIsAccepted(t *testing.T) {
	t.Run("sudo with a large environment", func(t *testing.T) {
		requireAccepted(t, eventTime, sudoInfo(5000))
	})
	t.Run("logsh", func(t *testing.T) {
		meta := logshell.SessionMeta{
			SubmitUser: "alice", SubmitGroup: "alice", Host: "web1", Cwd: "/home/alice",
			User: "alice", Group: "alice", Command: "/bin/bash", Argv: []string{"-bash"},
			UID: 1000, GID: 1000, Rows: 24, Cols: 80, Source: "sshd",
			RunEnv: []string{"TERM=xterm"}, SessionID: "s", Nested: "true", ParentSession: "p",
			SudoClaim: "bob", SubmitUID: 1000, SubmitGID: 1000,
		}
		meta.Info.SSHCommand, meta.Info.SSHClient = "uptime", "192.0.2.1 1 22"
		meta.Info.Auth = logshell.AuthInfo{
			Method: "publickey", KeyID: "alice", Serial: 1<<64 - 1, Principals: []string{"alice"},
			CAFingerprint: "SHA256:ca", KeyFingerprint: "SHA256:key",
		}
		requireAccepted(t, eventTime, meta.InfoMessages())
	})
	t.Run("keys nothing reads", func(t *testing.T) {
		requireAccepted(t, eventTime, with(
			str("a", "v"), num("b", math.MinInt64), strs("c"), nums("d", -1, math.MaxInt64),
			&pb.InfoMessage{Key: "e"}, num("submituid", -1),
		))
	})
}
