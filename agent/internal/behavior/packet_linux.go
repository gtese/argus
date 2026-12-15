//go:build linux

package behavior

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type packetRuntime struct {
	fd   int
	once sync.Once
}

func (p *packetRuntime) Close() error {
	var err error
	p.once.Do(func() { err = unix.Close(p.fd) })
	return err
}

func startPacketSniffer(ctx context.Context, hints *flowHintCache) (*packetRuntime, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, err
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 512*1024)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVLOWAT, 1)
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL), Ifindex: 0,
	}); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	filter := packetFilter()
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len: uint16(len(filter)), Filter: &filter[0],
	}); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	result := &packetRuntime{fd: fd}
	go func() {
		defer result.Close()
		buffer := make([]byte, 4096)
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			if ctx.Err() != nil {
				return
			}
			count, err := unix.Poll(poll, 50)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			if count == 0 {
				continue
			}
			n, _, err := unix.Recvfrom(fd, buffer, unix.MSG_DONTWAIT)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			if n > 0 {
				hints.observePacket(buffer[:n], time.Now())
			}
		}
	}()
	return result, nil
}

func htons(value uint16) uint16 {
	return value<<8 | value>>8
}

// packetFilter limits userspace copies to IPv4 DNS and cleartext HTTP/TLS/proxy
// ports. It accepts either source or destination port matches.
func packetFilter() []unix.SockFilter {
	const (
		ldH    = 0x28
		ldB    = 0x30
		ldHInd = 0x48
		ldXMsh = 0xb1
		jmpEq  = 0x15
		ret    = 0x06
	)
	return []unix.SockFilter{
		{Code: ldH, K: 12},
		{Code: jmpEq, Jf: 18, K: 0x0800},
		{Code: ldXMsh, K: 14},
		{Code: ldB, K: 23},
		{Code: jmpEq, Jf: 10, K: 6},
		{Code: ldHInd, K: 16},
		{Code: jmpEq, Jt: 14, K: 443},
		{Code: jmpEq, Jt: 13, K: 80},
		{Code: jmpEq, Jt: 12, K: 3128},
		{Code: jmpEq, Jt: 11, K: 3129},
		{Code: ldHInd, K: 14},
		{Code: jmpEq, Jt: 9, K: 443},
		{Code: jmpEq, Jt: 8, K: 80},
		{Code: jmpEq, Jt: 7, K: 3128},
		{Code: jmpEq, Jt: 6, K: 3129},
		{Code: jmpEq, Jf: 4, K: 17},
		{Code: ldHInd, K: 16},
		{Code: jmpEq, Jt: 3, K: 53},
		{Code: ldHInd, K: 14},
		{Code: jmpEq, Jt: 1, K: 53},
		{Code: ret, K: 0},
		{Code: ret, K: 0xffff},
	}
}
