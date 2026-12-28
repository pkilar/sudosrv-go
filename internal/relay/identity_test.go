package relay

import (
	"slices"

	pb "sudosrv/pkg/sudosrv_proto"
)

// identified returns the info values every accept and reject has to carry,
// followed by info, whose entries win where a key repeats.
func identified(info ...*pb.InfoMessage) []*pb.InfoMessage {
	str := func(k, v string) *pb.InfoMessage {
		return &pb.InfoMessage{Key: k, Value: &pb.InfoMessage_Strval{Strval: v}}
	}
	msgs := []*pb.InfoMessage{
		str("submituser", "alice"), str("submithost", "host"),
		str("runuser", "root"), str("command", "/bin/sh"),
	}
	for _, m := range info {
		if i := slices.IndexFunc(msgs, func(have *pb.InfoMessage) bool { return have.GetKey() == m.GetKey() }); i >= 0 {
			msgs[i] = m
		} else {
			msgs = append(msgs, m)
		}
	}
	if !slices.ContainsFunc(msgs, func(m *pb.InfoMessage) bool { return m.GetKey() == "runargv" }) {
		msgs = append(msgs, &pb.InfoMessage{Key: "runargv", Value: &pb.InfoMessage_Strlistval{Strlistval: &pb.InfoMessage_StringList{Strings: []string{"sh"}}}})
	}
	return msgs
}
