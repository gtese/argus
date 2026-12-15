//go:build linux

package behavior

import (
	"context"
	"errors"
	"net"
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

func startPacketSniffer(ctx context.Context, hints *flowHintCache, localIP string) (*packetRuntime, error) {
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
	filter := packetFilter(localIP)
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
func packetFilter(localIP string) []unix.SockFilter {
	const (
		ldH    = 0x28
		ldB    = 0x30
		ldHInd = 0x48
		ldXMsh = 0xb1
		jmpEq  = 0x15
		ret    = 0x06
	)
	program := cBPFProgram{labels: make(map[string]int)}
	program.loadH(12)
	program.jump(jmpEq, 0x0800, "ipv4", "drop")
	program.mark("ipv4")
	if parsed := net.ParseIP(localIP).To4(); parsed != nil {
		program.loadXShift(14)
		for index, value := range parsed {
			program.loadBIndexed(uint32(12 + index))
			program.jump(jmpEq, uint32(value), "", "drop")
		}
	}
	program.mark("protocols")
	program.loadXShift(14)
	program.loadB(23)
	program.jump(jmpEq, 6, "tcp", "udp")
	program.mark("tcp")
	program.loadHIndexed(16)
	program.jump(jmpEq, 443, "accept", "")
	program.jump(jmpEq, 80, "accept", "")
	program.jump(jmpEq, 3128, "accept", "")
	program.jump(jmpEq, 3129, "accept", "")
	program.branch("udp")
	program.mark("udp")
	program.jump(jmpEq, 17, "udp_ports", "drop")
	program.mark("udp_ports")
	program.loadHIndexed(16)
	program.jump(jmpEq, 53, "accept", "")
	program.loadHIndexed(14)
	program.jump(jmpEq, 53, "accept", "drop")
	program.mark("drop")
	program.emit(unix.SockFilter{Code: ret, K: 0})
	program.mark("accept")
	program.emit(unix.SockFilter{Code: ret, K: 0xffff})
	return program.resolve()
}

type cBPFFixup struct {
	index      int
	trueLabel  string
	falseLabel string
}

type cBPFProgram struct {
	instructions []unix.SockFilter
	labels       map[string]int
	fixups       []cBPFFixup
}

func (p *cBPFProgram) emit(instruction unix.SockFilter) {
	p.instructions = append(p.instructions, instruction)
}
func (p *cBPFProgram) mark(name string)           { p.labels[name] = len(p.instructions) }
func (p *cBPFProgram) loadH(offset uint32)        { p.emit(unix.SockFilter{Code: 0x28, K: offset}) }
func (p *cBPFProgram) loadB(offset uint32)        { p.emit(unix.SockFilter{Code: 0x30, K: offset}) }
func (p *cBPFProgram) loadXShift(value uint32)    { p.emit(unix.SockFilter{Code: 0xb1, K: value}) }
func (p *cBPFProgram) loadHIndexed(offset uint32) { p.emit(unix.SockFilter{Code: 0x48, K: offset}) }
func (p *cBPFProgram) loadBIndexed(offset uint32) { p.emit(unix.SockFilter{Code: 0x50, K: offset}) }

func (p *cBPFProgram) jump(code uint16, value uint32, trueLabel, falseLabel string) {
	p.fixups = append(p.fixups, cBPFFixup{index: len(p.instructions), trueLabel: trueLabel, falseLabel: falseLabel})
	p.emit(unix.SockFilter{Code: code, K: value})
}

func (p *cBPFProgram) branch(label string) {
	p.fixups = append(p.fixups, cBPFFixup{index: len(p.instructions), trueLabel: "", falseLabel: label})
	p.emit(unix.SockFilter{Code: 0x05, K: 0})
}

func (p *cBPFProgram) resolve() []unix.SockFilter {
	for _, fixup := range p.fixups {
		next := fixup.index + 1
		if p.instructions[fixup.index].Code == 0x05 {
			p.instructions[fixup.index].K = uint32(p.labels[fixup.falseLabel] - next)
			continue
		}
		if fixup.trueLabel != "" {
			p.instructions[fixup.index].Jt = uint8(p.labels[fixup.trueLabel] - next)
		}
		if fixup.falseLabel != "" {
			p.instructions[fixup.index].Jf = uint8(p.labels[fixup.falseLabel] - next)
		}
	}
	return p.instructions
}
