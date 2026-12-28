// SPDX-License-Identifier: Apache-2.0
// Filename: internal/connection/info_rules_test.go
package connection

import (
	"strings"

	pb "sudosrv/pkg/sudosrv_proto"
)

// infoRuleCases are messages whose info list or event time must be refused.
// invalidMessages includes them, so each is sent through a handler in both
// modes, answered with an error and leaves nothing behind.
func infoRuleCases() map[string]validationCase {
	late := &pb.TimeSpec{TvSec: 1, TvNsec: 1e9}
	early := &pb.TimeSpec{TvSec: -1}
	noArgv := infoWith("runargv", nil)

	cases := map[string]validationCase{
		"accept without runargv":        {nothingOpen, acceptOf(at, true, noArgv)},
		"accept submit_time early":      {nothingOpen, acceptOf(early, true, validInfo())},
		"event accept submit_time late": {nothingOpen, acceptOf(late, false, validInfo())},
		"reject submit_time early":      {nothingOpen, rejectOf(early, "no", validInfo())},
		"alert alert_time late":         {nothingOpen, alertOf(late, "r", validInfo())},
		"sub-command submit_time late":  {ioOpen, acceptOf(late, false, validInfo())},
		"in-session alert time early":   {ioOpen, alertOf(early, "r", nil)},
		"accept too many entries":       {nothingOpen, acceptOf(at, true, manyEntries(1025))},
		"accept key too long":           {nothingOpen, acceptOf(at, true, validInfo(strInfo(strings.Repeat("k", 256), "v")))},
		"accept key cut by a NUL":       {nothingOpen, acceptOf(at, true, validInfo(strInfo("columns\x00x", "v")))},
		"accept runargv as text":        {nothingOpen, acceptOf(at, true, infoWith("runargv", strInfo("runargv", "sh")))},
		"event accept command twice":    {nothingOpen, acceptOf(at, false, validInfo(strInfo("command", "/bin/true")))},
		"reject command twice":          {nothingOpen, rejectOf(at, "no", validInfo(listInfo("command", "/bin/true")))},
		"alert command twice":           {nothingOpen, alertOf(at, "r", validInfo(strInfo("command", "")))},
		"sub-command command twice":     {ioOpen, acceptOf(at, false, validInfo(strInfo("command", "/bin/true")))},
		"sub-command reject exit_value": {ioOpen, rejectOf(at, "no", validInfo(numInfo("exit_value", 0)))},
		"in-session alert server_time":  {eventOpen, alertOf(at, "r", validInfo(strInfo("server_time", "0")))},
		"reject reason as info":         {nothingOpen, rejectOf(at, "no", validInfo(strInfo("reason", "yes")))},
		"alert signal as number":        {nothingOpen, alertOf(at, "r", validInfo(numInfo("signal", 1)))},
	}
	// An entry without a value is left out of a record, but it is still a use
	// of its key, and satisfies no requirement.
	unset := func(key string) *pb.InfoMessage { return &pb.InfoMessage{Key: key} }
	cases["accept command unset"] = validationCase{nothingOpen, acceptOf(at, true, infoWith("command", unset("command")))}
	cases["accept runargv unset"] = validationCase{nothingOpen, acceptOf(at, true, infoWith("runargv", unset("runargv")))}
	cases["accept command twice, once unset"] = validationCase{nothingOpen, acceptOf(at, true, validInfo(unset("command")))}
	cases["accept unset uuid"] = validationCase{nothingOpen, acceptOf(at, true, validInfo(unset("uuid")))}
	cases["event accept server_compressed"] = validationCase{nothingOpen, acceptOf(at, false, validInfo(strInfo("server_compressed", "no")))}

	// The keys that make sudoreplay drop a session, or that would write the
	// server's part of a record.
	for _, key := range []string{
		"dumped_core", "exit_value", "iolog_offset", "iolog_path", "peeraddr",
		"run_time", "server_log_id", "signal", "submit_time", "timestamp", "uuid",
	} {
		cases["accept sends "+key] = validationCase{nothingOpen, acceptOf(at, true, validInfo(strInfo(key, "x")))}
		cases["event accept sends "+key] = validationCase{nothingOpen, acceptOf(at, false, validInfo(numInfo(key, 0)))}
	}
	return cases
}

func manyEntries(n int) []*pb.InfoMessage {
	info := validInfo()
	for i := len(info); i < n; i++ {
		info = append(info, numInfo("extra_"+strings.Repeat("x", i%200)+strings.Repeat("y", i/200), 1))
	}
	return info
}
