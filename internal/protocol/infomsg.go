// SPDX-License-Identifier: Apache-2.0
// Filename: internal/protocol/infomsg.go
package protocol

import (
	"fmt"
	"log/slog"
	"slices"

	pb "sudosrv/pkg/sudosrv_proto"
)

// InfoMsgsToMap converts a slice of InfoMessage entries to a generic map keyed
// by InfoMessage.Key. Entries with empty keys are skipped (matching C
// sudo_logsrvd, which treats keyless entries as malformed). Strval, Numval,
// Strlistval and Numlistval values are unwrapped to their underlying Go types
// (string, int64, []string, []int64); a number list is kept only under a key
// TakesNumberList accepts. Unknown value variants are dropped (preserving
// forward-compat with future proto extensions) but logged at Debug so a new
// field doesn't quietly disappear from audit records.
func InfoMsgsToMap(infos []*pb.InfoMessage) map[string]any {
	out := make(map[string]any, len(infos))
	for _, info := range infos {
		key := info.GetKey()
		if key == "" {
			continue
		}
		switch v := info.Value.(type) {
		case *pb.InfoMessage_Strval:
			out[key] = v.Strval
		case *pb.InfoMessage_Numval:
			out[key] = v.Numval
		case *pb.InfoMessage_Strlistval:
			out[key] = StringList(v.Strlistval)
		case *pb.InfoMessage_Numlistval:
			if !TakesNumberList(key) {
				slog.Warn("InfoMessage number list not recorded: the key holds another type", "key", key)
				continue
			}
			out[key] = NumberList(v.Numlistval)
		default:
			slog.Debug("InfoMessage variant dropped (unknown type)",
				"key", key, "type", fmt.Sprintf("%T", v))
		}
	}
	return out
}

// StringList returns a list value that is never nil, and that the caller owns.
//
// Never nil, because protobuf cannot tell an empty repeated field from an
// absent one: both encode to nothing, so a DELIBERATELY empty list -- submitenv,
// which logsh sends to state that no submit environment was recorded -- arrives
// as a nil slice. Left alone that marshals to JSON `null`, which claims the
// value is unknown rather than empty. C writes an empty array, and so must this.
//
// Owned by the caller, because the results outlive the message they came from:
// storage.Session keeps them in logMeta for the whole session and re-marshals
// them on every log.json update, long after the AcceptMessage is out of scope.
// Returning the message's own slice would make that state alias memory owned by
// the protobuf runtime, so a caller that later reused or mutated the message
// would silently rewrite a session's recorded metadata. Strings are immutable,
// so a shallow copy is a complete one, and these lists are a handful of entries
// read once per session.
func StringList(l *pb.InfoMessage_StringList) []string {
	if s := l.GetStrings(); len(s) > 0 {
		return slices.Clone(s)
	}
	// Not slices.Clone here: it propagates nil for a nil input, which is the one
	// result this function exists to rule out.
	return []string{}
}

// typedInfoKeys are the members of log.json that sudo reads as something other
// than a list of numbers (lib/eventlog/parse_json.c, evlog_json_keys).
var typedInfoKeys = map[string]bool{
	"columns": true, "command": true, "dumped_core": true, "exit_value": true,
	"iolog_file": true, "iolog_offset": true, "iolog_path": true, "lines": true,
	"peeraddr": true, "run_time": true, "runargv": true, "runchroot": true,
	"runcwd": true, "runenv": true, "runenv_override": true, "rungid": true,
	"rungroup": true, "runuid": true, "runuser": true, "signal": true,
	"source": true, "submitcwd": true, "submitenv": true, "submitgroup": true,
	"submithost": true, "submituser": true, "timestamp": true, "ttyname": true,
	"uuid": true,
}

// TakesNumberList reports whether a list of numbers sent under key can be
// recorded. It cannot under a key sudo reads as another type: sudoreplay
// refuses a whole log.json over one such member, and the list would displace
// the value the session is identified by. C ignores it there too.
func TakesNumberList(key string) bool {
	return key != "" && !typedInfoKeys[key]
}

// NumberList returns a list value that is never nil, and that the caller owns,
// for the reasons given at StringList.
func NumberList(l *pb.InfoMessage_NumberList) []int64 {
	if n := l.GetNumbers(); len(n) > 0 {
		return slices.Clone(n)
	}
	return []int64{}
}
