//go:build linux

package browserbridge

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func peerCredentials(connection *net.UnixConn) (uid uint32, gid uint32, err error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var credential *unix.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		credential, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if sockErr != nil {
		return 0, 0, sockErr
	}
	if credential == nil {
		return 0, 0, fmt.Errorf("peer credentials are unavailable")
	}
	return credential.Uid, credential.Gid, nil
}
