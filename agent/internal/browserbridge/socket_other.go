//go:build !linux

package browserbridge

import (
	"errors"
	"net"
)

func peerCredentials(*net.UnixConn) (uint32, uint32, error) {
	return 0, 0, errors.New("browser bridge peer credentials require Linux")
}
