// SPDX-License-Identifier: Apache-2.0

package connection

import (
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"sudosrv/internal/protocol"
	pb "sudosrv/pkg/sudosrv_proto"
)

// sudo_logsrvd 1.9.17p2 reads past an argument vector that is not there, an
// empty one included, so an I/O session without one is refused, in a relay
// before it is journalled.
func TestIOSessionWithoutAnArgumentVectorIsRefused(t *testing.T) {
	cases := map[string]*pb.InfoMessage{
		"absent":         nil,
		"an empty list":  listInfo("runargv"),
		"no value":       unsetInfo("runargv"),
		"a string":       strInfo("runargv", "ls"),
		"a number":       numInfo("runargv", 1),
		"a number list":  numListOf("runargv", 1, 2),
		"an empty entry": listInfo("runargv", ""), // accepted, as by C
	}
	for _, mode := range []string{"local", "relay"} {
		for name, argv := range cases {
			t.Run(mode+"/"+name, func(t *testing.T) {
				dir := t.TempDir()
				lh := startHandler(t, validationConfig(t, mode, dir), nil)
				failPromptly(t, lh)
				lh.send(t, acceptOf(at, true, infoWith("runargv", argv)))
				reply := lh.reply(t)
				if name == "an empty entry" {
					if reply.GetLogId() == "" {
						t.Fatalf("reply = %v, want a log_id", reply)
					}
					return
				}
				if reply.GetError() == "" {
					t.Fatalf("reply = %v, want an error", reply)
				}
				lh.expectClosed(t)
				lh.expectReturned(t)
				for path := range storedFiles(t, dir) {
					if base := filepath.Base(path); base == "log.json" || strings.HasSuffix(base, ".log") {
						t.Errorf("%s was written for a refused session", path)
					}
				}
			})
		}
	}
}

func numListOf(key string, values ...int64) *pb.InfoMessage {
	return &pb.InfoMessage{Key: key, Value: &pb.InfoMessage_Numlistval{
		Numlistval: &pb.InfoMessage_NumberList{Numbers: values},
	}}
}

// Only an I/O session needs an argument vector: nothing else makes C write the
// file it reads it for.
func TestAnEmptyArgumentVectorIsAcceptedWithoutAnIOLog(t *testing.T) {
	for _, mode := range []string{"local", "relay"} {
		t.Run(mode, func(t *testing.T) {
			info := infoWith("runargv", listInfo("runargv"))
			err := protocol.ValidateClientMessage(acceptOf(at, false, info), protocol.NoSession)
			if err != nil {
				t.Errorf("event-only accept: %v", err)
			}
			if err := protocol.ValidateClientMessage(acceptOf(at, true, info), protocol.IOSession); err != nil {
				t.Errorf("sub-command accept: %v", err)
			}
		})
	}
}

// What C cannot build an event record without is refused when it is empty too.
func TestRequiredInfoValuesCannotBeEmpty(t *testing.T) {
	for _, key := range []string{"submituser", "submithost", "runuser", "command"} {
		info := infoWith(key, strInfo(key, ""))
		for name, msg := range map[string]*pb.ClientMessage{
			"accept":            acceptOf(at, true, info),
			"event-only accept": acceptOf(at, false, info),
			"reject":            rejectOf(at, "no", info),
			"alert":             alertOf(at, "seen", info),
		} {
			t.Run(key+"/"+name, func(t *testing.T) {
				err := protocol.ValidateClientMessage(msg, protocol.NoSession)
				if err == nil || !strings.Contains(err.Error(), key) {
					t.Errorf("error = %v, want %s missing", err, key)
				}
			})
		}
	}
}

// padded is validInfo and a submitcwd, filled up to n entries. It names no
// runcwd, so the server derives one.
func padded(n int) []*pb.InfoMessage {
	info := validInfo(strInfo("submitcwd", "/home/alice"))
	for i := len(info); i < n; i++ {
		info = append(info, numInfo(fmt.Sprintf("pad%04d", i), 1))
	}
	return info
}

// The limit on entries counts what the client sent, not the runcwd the server
// adds to it.
func TestTheInfoLimitCountsWhatTheClientSent(t *testing.T) {
	for _, mode := range []string{"local", "relay"} {
		for _, expectIO := range []bool{true, false} {
			for n, want := range map[int]struct{ accepted, runcwd bool }{
				protocol.InfoEntriesMax - 1: {accepted: true, runcwd: true},
				protocol.InfoEntriesMax:     {accepted: true},
				protocol.InfoEntriesMax + 1: {},
			} {
				t.Run(fmt.Sprintf("%s/io=%v/%d entries", mode, expectIO, n), func(t *testing.T) {
					dir := t.TempDir()
					lh := startHandler(t, validationConfig(t, mode, dir), nil)
					failPromptly(t, lh)
					sent := acceptOf(at, expectIO, padded(n))
					lh.send(t, proto.CloneOf(sent))
					// An event-only session answers nothing, so the exit
					// shows that it was taken.
					if !expectIO && want.accepted {
						lh.send(t, exitOf(0, ""))
						_ = lh.conn.Close()
						lh.expectReturned(t)
					} else if reply := lh.reply(t); (reply.GetLogId() != "") != want.accepted {
						t.Fatalf("reply = %v, want accepted = %v", reply, want.accepted)
					}
					if !want.accepted {
						return
					}
					if mode == "local" {
						record := storedFiles(t, dir)[oneRecord(t, dir)]
						if got := strings.Contains(record, `"runcwd"`); got != want.runcwd {
							t.Errorf("log.json holds runcwd = %v, want %v", got, want.runcwd)
						}
						return
					}
					messages := journalled(t, dir)
					if len(messages) == 0 {
						t.Fatal("nothing was journalled")
					}
					entries := len(messages[0].GetAcceptMsg().GetInfoMsgs())
					if max := protocol.InfoEntriesMax; entries > max {
						t.Errorf("journalled accept has %d entries, more than the %d the upstream takes", entries, max)
					}
					if !want.runcwd && !proto.Equal(messages[0], sent) {
						t.Error("journalled accept differs from the one sent")
					}
				})
			}
		}
	}
}

// namedInfoKeys are the keys that have a type of their own.
var namedInfoKeys = []string{
	"columns", "command", "lines", "runargv", "runchroot", "runcwd", "runenv",
	"runenv_override", "rungid", "rungroup", "runuid", "runuser", "source",
	"submitcwd", "submitenv", "submitgroup", "submithost", "submituser", "ttyname",
}

const (
	leftOutText   = "leftout-marker"
	leftOutNumber = 918273645546
)

// wrongValues is a value of every type for key, each carrying a marker.
func wrongValues(key string) map[string]*pb.InfoMessage {
	return map[string]*pb.InfoMessage{
		"a string":      strInfo(key, leftOutText),
		"a number":      numInfo(key, leftOutNumber),
		"a list":        listInfo(key, leftOutText),
		"a number list": numListOf(key, leftOutNumber),
		"no value":      unsetInfo(key),
	}
}

// An entry that log.json leaves out is not read for the event log either. The
// event log names no key it could be read by today: the fields it is taken from
// are held to it, so that naming one cannot bring the entry back.
func TestAnEntryLeftOutOfTheRecordIsNotReadForTheEvent(t *testing.T) {
	for _, key := range namedInfoKeys {
		for name, entry := range wrongValues(key) {
			if len(protocol.RecordedInfo([]*pb.InfoMessage{entry})) != 0 {
				continue // the type of the key
			}
			t.Run(key+"/"+name, func(t *testing.T) {
				got := newEventInfo(infoWith(key, entry))
				want := newEventInfo(infoWith(key, nil))
				if !reflect.DeepEqual(got, want) {
					t.Errorf("event fields = %+v, want %+v", got, want)
				}
			})
		}
	}
}

// Nothing of a left out entry reaches a stored file, a path or the event log of
// a session.
func TestALeftOutEntryReachesNoFileOrPath(t *testing.T) {
	for _, name := range []string{"a string", "a number", "a list", "a number list", "no value"} {
		for _, expectIO := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/io=%v", name, expectIO), func(t *testing.T) {
				events := eventLogToFile(t, true)
				cfg := localCommitConfig(t, false, false)
				cfg.LocalStorage.IologDir = "%{LIVEDIR}/%{rungroup}_%{runuid}_%{rungid}_%{submitgroup}"

				info := validInfo()
				for _, key := range namedInfoKeys {
					switch key {
					case "command", "runuser", "submithost", "submituser":
						continue // refused without them
					case "runargv":
						if expectIO {
							continue
						}
						info = infoWith(key, nil)
					}
					if entry := wrongValues(key)[name]; len(protocol.RecordedInfo([]*pb.InfoMessage{entry})) == 0 {
						info = append(info, entry)
					}
				}

				lh := startHandler(t, cfg, nil)
				failPromptly(t, lh)
				lh.send(t, acceptOf(at, expectIO, info))
				if expectIO {
					if reply := lh.reply(t); reply.GetLogId() == "" {
						t.Fatalf("reply = %v, want a log_id", reply)
					}
				}
				lh.send(t, exitOf(0, ""))
				if expectIO {
					lh.reply(t)
				}
				_ = lh.conn.Close()
				lh.expectReturned(t)

				seen := map[string]string{"the event log": events()}
				for path, content := range storedFiles(t, cfg.LocalStorage.LogDirectory) {
					seen[path] = path + "\n" + content
				}
				if seen["the event log"] == "" || len(seen) < 2 {
					t.Fatalf("nothing was recorded: %v", seen)
				}
				for where, content := range seen {
					for _, marker := range []string{leftOutText, fmt.Sprint(int64(leftOutNumber))} {
						if strings.Contains(content, marker) {
							t.Errorf("%s holds %q: %s", where, marker, content)
						}
					}
				}
			})
		}
	}
}
