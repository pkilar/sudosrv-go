package relay

import pb "sudosrv/pkg/sudosrv_proto"

// identified returns the info values every accept and reject has to carry,
// followed by info, whose entries win where a key repeats.
func identified(info ...*pb.InfoMessage) []*pb.InfoMessage {
	str := func(k, v string) *pb.InfoMessage {
		return &pb.InfoMessage{Key: k, Value: &pb.InfoMessage_Strval{Strval: v}}
	}
	return append([]*pb.InfoMessage{
		str("submituser", "alice"), str("submithost", "host"),
		str("runuser", "root"), str("command", "/bin/sh"),
	}, info...)
}
