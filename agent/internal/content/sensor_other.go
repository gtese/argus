//go:build !linux

package content

import (
	"context"
	"errors"
	"sync/atomic"
)

const sampleMaxCapture = 34560

type captureEvent struct {
	PID         int
	StreamKey   uint32
	Offset      uint32
	TotalLength uint32
	Source      uint32
	Comm        string
	UID         uint32
	GID         uint32
	Data        []byte
}

func (e captureEvent) adapter() string { return "unsupported" }

type probeRuntime struct {
	ssl, evp     bool
	gnutls       bool
	lost         atomic.Uint64
	queueDropped atomic.Uint64
}

func (r *probeRuntime) Close() error { return nil }

func startSSLWriteProbe(context.Context, string, string, map[string]struct{}, map[string]struct{}, map[string]struct{}, chan<- captureEvent) (*probeRuntime, error) {
	return nil, errors.New("content uprobes require Linux")
}
