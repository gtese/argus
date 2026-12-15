//go:build !linux

package behavior

import (
	"context"
	"errors"
)

type ebpfRuntime struct{}

func (*ebpfRuntime) Close() error { return nil }

func startEBPF(context.Context, chan<- ebpfObservation) (*ebpfRuntime, error) {
	return nil, errors.New("eBPF is available only on Linux")
}
