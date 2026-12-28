// SPDX-License-Identifier: Apache-2.0
// Filename: internal/relay/restart.go
package relay

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	pb "sudosrv/pkg/sudosrv_proto"
	"time"
)

// checkResumePoint refuses a resume_point that is not a well-formed TimeSpec,
// as C's handle_restart does with valid_timespec.
func checkResumePoint(rp *pb.TimeSpec) error {
	switch {
	case rp == nil:
		return errors.New("resume_point is missing")
	case rp.GetTvSec() < 0:
		return fmt.Errorf("resume_point has negative seconds %d", rp.GetTvSec())
	case rp.GetTvNsec() < 0 || rp.GetTvNsec() >= int32(time.Second):
		return fmt.Errorf("resume_point has nanoseconds %d out of range", rp.GetTvNsec())
	}
	return nil
}

// checkResumable reads a journal and refuses to resume it if it is complete or
// if resume_point is beyond the elapsed time it holds. A truncated last record
// ends the scan; any other damage refuses the restart, since neither property
// can then be established.
func checkResumable(journal io.Reader, resumePoint *pb.TimeSpec) error {
	r := bufio.NewReader(journal)
	var elapsed time.Duration
	for {
		msg, err := readProtoMessage(r)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read cached session: %w", err)
		}
		if isExitMessage(msg) {
			return errors.New("cached session is complete and cannot be resumed")
		}
		elapsed += durationFromTimeSpec(messageDelay(msg))
	}

	// Seconds are compared first: converting a huge value to a Duration would
	// overflow.
	if resumePoint.GetTvSec() > int64(elapsed/time.Second) || durationFromTimeSpec(resumePoint) > elapsed {
		return fmt.Errorf("resume_point %d.%09ds is beyond the %v the cached session holds",
			resumePoint.GetTvSec(), resumePoint.GetTvNsec(), elapsed)
	}
	return nil
}
