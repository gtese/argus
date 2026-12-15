//go:build !linux

package content

import (
	"context"
	"errors"
	"sync/atomic"
)

type captureEvent struct {
	PID       int
	StreamKey uint32
	Comm      string
	UID       uint32
	GID       uint32
	Data      []byte
}

type probeRuntime struct{ lost atomic.Uint64 }

func (r *probeRuntime) Close() error { return nil }

func startSSLWriteProbe(context.Context, string, chan<- captureEvent) (*probeRuntime, error) {
	return nil, errors.New("content uprobes require Linux")
}
