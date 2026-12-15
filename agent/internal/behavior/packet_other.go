//go:build !linux

package behavior

import (
	"context"
	"errors"
)

type packetRuntime struct{}

func (*packetRuntime) Close() error { return nil }

func startPacketSniffer(context.Context, *flowHintCache, string) (*packetRuntime, error) {
	return nil, errors.New("raw packet hints are available only on Linux")
}
