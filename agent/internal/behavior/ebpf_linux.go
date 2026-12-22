//go:build linux

package behavior

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
)

type ebpfRuntime struct {
	events *ebpf.Map
	reader *perf.Reader
	progs  []*ebpf.Program
	links  []link.Link
	openat bool
}

func (r *ebpfRuntime) Close() error {
	var first error
	for _, attached := range r.links {
		if err := attached.Close(); err != nil && first == nil {
			first = err
		}
	}
	if r.reader != nil {
		if err := r.reader.Close(); err != nil && first == nil {
			first = err
		}
	}
	for _, program := range r.progs {
		if err := program.Close(); err != nil && first == nil {
			first = err
		}
	}
	if r.events != nil {
		if err := r.events.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func startEBPF(_ context.Context, out chan<- ebpfObservation) (*ebpfRuntime, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	events, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "argus_events", Type: ebpf.PerfEventArray,
	})
	if err != nil {
		return nil, fmt.Errorf("create perf map: %w", err)
	}
	runtime := &ebpfRuntime{events: events}
	reader, err := perf.NewReader(events, 8*os.Getpagesize())
	if err != nil {
		_ = runtime.Close()
		return nil, fmt.Errorf("create perf reader: %w", err)
	}
	runtime.reader = reader
	attach := []struct {
		kind  uint32
		group string
		name  string
	}{
		{ebpfEventExec, "sched", "sched_process_exec"},
		{ebpfEventExit, "sched", "sched_process_exit"},
		{ebpfEventConnect, "syscalls", "sys_enter_connect"},
	}
	for _, spec := range attach {
		program, err := ebpf.NewProgram(ebpfProgramSpec(events.FD(), spec.kind))
		if err != nil {
			_ = runtime.Close()
			return nil, fmt.Errorf("load %s tracepoint program: %w", spec.name, err)
		}
		runtime.progs = append(runtime.progs, program)
		attached, err := link.Tracepoint(spec.group, spec.name, program, nil)
		if err != nil {
			_ = runtime.Close()
			return nil, fmt.Errorf("attach %s/%s: %w", spec.group, spec.name, err)
		}
		runtime.links = append(runtime.links, attached)
	}
	tcpState, err := ebpf.NewProgram(ebpfTCPStateProgramSpec(events.FD()))
	if err != nil {
		_ = runtime.Close()
		return nil, fmt.Errorf("load TCP state tracepoint program: %w", err)
	}
	runtime.progs = append(runtime.progs, tcpState)
	tcpLink, err := link.Tracepoint("sock", "inet_sock_set_state", tcpState, nil)
	if err != nil {
		_ = runtime.Close()
		return nil, fmt.Errorf("attach sock/inet_sock_set_state: %w", err)
	}
	runtime.links = append(runtime.links, tcpLink)
	openat, err := ebpf.NewProgram(ebpfOpenatProgramSpec(events.FD()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "argus-agent: SFTP file metadata probe unavailable: %v\n", err)
	} else {
		openatLink, attachErr := link.Tracepoint("syscalls", "sys_enter_openat", openat, nil)
		if attachErr != nil {
			_ = openat.Close()
			fmt.Fprintf(os.Stderr, "argus-agent: SFTP file metadata probe attach failed: %v\n", attachErr)
		} else {
			runtime.progs = append(runtime.progs, openat)
			runtime.links = append(runtime.links, openatLink)
			runtime.openat = true
		}
	}
	go func() {
		for {
			record, err := reader.Read()
			if err != nil {
				if errors.Is(err, perf.ErrClosed) {
					return
				}
				continue
			}
			if len(record.RawSample) < 4 {
				if record.LostSamples > 0 {
					select {
					case out <- ebpfObservation{Lost: record.LostSamples, ObservedAt: time.Now()}:
					default:
					}
				}
				continue
			}
			kind := binary.LittleEndian.Uint32(record.RawSample[0:4])
			if kind == ebpfEventOpen {
				observation, ok := decodeOpenatSample(record.RawSample, record.LostSamples, time.Now())
				if !ok {
					continue
				}
				select {
				case out <- observation:
				default:
				}
				continue
			}
			if kind == ebpfEventTCPState {
				if len(record.RawSample) < 64 {
					continue
				}
				family := binary.LittleEndian.Uint32(record.RawSample[12:16])
				sourceIP, destinationIP := "", ""
				switch family {
				case 2:
					sourceIP = netip.AddrFrom4([4]byte(record.RawSample[24:28])).String()
					destinationIP = netip.AddrFrom4([4]byte(record.RawSample[28:32])).String()
				case 10:
					sourceIP = netip.AddrFrom16([16]byte(record.RawSample[32:48])).String()
					destinationIP = netip.AddrFrom16([16]byte(record.RawSample[48:64])).String()
				default:
					continue
				}
				observation := ebpfObservation{
					Kind:     ebpfEventTCPState,
					OldState: int(binary.LittleEndian.Uint32(record.RawSample[4:8])),
					NewState: int(binary.LittleEndian.Uint32(record.RawSample[8:12])),
					SourceIP: sourceIP, DestinationIP: destinationIP,
					SourcePort:      uint16(binary.LittleEndian.Uint32(record.RawSample[16:20])),
					DestinationPort: uint16(binary.LittleEndian.Uint32(record.RawSample[20:24])),
					Lost:            record.LostSamples, ObservedAt: time.Now(),
				}
				select {
				case out <- observation:
				default:
				}
				continue
			}
			if len(record.RawSample) < 16 {
				continue
			}
			observation := ebpfObservation{
				Kind:       kind,
				PID:        binary.LittleEndian.Uint32(record.RawSample[4:8]),
				TGID:       binary.LittleEndian.Uint32(record.RawSample[8:12]),
				Lost:       record.LostSamples,
				ObservedAt: time.Now(),
			}
			select {
			case out <- observation:
			default:
			}
		}
	}()
	return runtime, nil
}

// ebpfOpenatProgramSpec emits read-only file opens performed by the
// sftp-server process. The path is metadata only; file contents are never
// read or copied into the event.
func ebpfOpenatProgramSpec(eventsFD int) *ebpf.ProgramSpec {
	instructions := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.Mov.Imm(asm.R2, 0),
	}
	for offset := int16(-320); offset <= -36; offset += 4 {
		instructions = append(instructions, asm.StoreMem(asm.RFP, offset, asm.R2, asm.Word))
	}
	instructions = append(instructions,
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, -32),
		asm.Mov.Imm(asm.R2, 16),
		asm.FnGetCurrentComm.Call(),
		asm.LoadMem(asm.R0, asm.RFP, -32, asm.Word),
		asm.JNE.Imm(asm.R0, int32(0x70746673), "exit"), // sftp
		asm.LoadMem(asm.R0, asm.RFP, -28, asm.Word),
		asm.JNE.Imm(asm.R0, int32(0x7265732d), "exit"), // -ser
		asm.LoadMem(asm.R0, asm.RFP, -24, asm.Word),
		asm.JNE.Imm(asm.R0, int32(0x00726576), "exit"), // ver\0
		asm.Mov.Imm(asm.R2, int32(ebpfEventOpen)),
		asm.StoreMem(asm.RFP, -320, asm.R2, asm.Word),
		asm.FnGetCurrentPidTgid.Call(),
		asm.StoreMem(asm.RFP, -316, asm.R0, asm.Word),
		asm.Mov.Reg(asm.R1, asm.R0),
		asm.RSh.Imm(asm.R1, 32),
		asm.StoreMem(asm.RFP, -312, asm.R1, asm.Word),
		asm.LoadMem(asm.R3, asm.R6, 24, asm.DWord), // filename pointer
		asm.JEq.Imm(asm.R3, 0, "exit"),
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, -304),
		asm.Mov.Imm(asm.R2, 256),
		asm.FnProbeReadUserStr.Call(),
		asm.LoadMem(asm.R0, asm.R6, 32, asm.Word), // flags
		asm.StoreMem(asm.RFP, -308, asm.R0, asm.Word),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.LoadMapPtr(asm.R2, eventsFD),
		asm.LoadImm(asm.R3, 0xffffffff, asm.DWord),
		asm.Mov.Reg(asm.R4, asm.RFP),
		asm.Add.Imm(asm.R4, -320),
		asm.Mov.Imm(asm.R5, 288),
		asm.FnPerfEventOutput.Call(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	)
	return &ebpf.ProgramSpec{
		Name: "argus_openat", Type: ebpf.TracePoint, License: "GPL",
		Instructions: instructions,
	}
}

func ebpfTCPStateProgramSpec(eventsFD int) *ebpf.ProgramSpec {
	instructions := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		// Initialize the fixed 64-byte perf sample.
		asm.Mov.Imm(asm.R2, 0),
	}
	for offset := int16(-80); offset <= -20; offset += 4 {
		instructions = append(instructions, asm.StoreMem(asm.RFP, offset, asm.R2, asm.Word))
	}
	instructions = append(instructions,
		asm.Mov.Imm(asm.R2, int32(ebpfEventTCPState)),
		asm.StoreMem(asm.RFP, -80, asm.R2, asm.Word),
		asm.LoadMem(asm.R0, asm.R6, 16, asm.Word), // oldstate
		asm.StoreMem(asm.RFP, -76, asm.R0, asm.Word),
		asm.LoadMem(asm.R0, asm.R6, 20, asm.Word), // newstate
		asm.StoreMem(asm.RFP, -72, asm.R0, asm.Word),
		asm.JEq.Imm(asm.R0, 1, "emit"),
		asm.JNE.Imm(asm.R0, 7, "exit"),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("emit"),
		asm.LoadMem(asm.R0, asm.R6, 30, asm.Byte), // protocol
		asm.JNE.Imm(asm.R0, 6, "exit"),
		asm.LoadMem(asm.R0, asm.R6, 28, asm.Half), // family
		asm.StoreMem(asm.RFP, -68, asm.R0, asm.Word),
		asm.LoadMem(asm.R0, asm.R6, 24, asm.Half), // sport
		asm.StoreMem(asm.RFP, -64, asm.R0, asm.Word),
		asm.LoadMem(asm.R0, asm.R6, 26, asm.Half), // dport
		asm.StoreMem(asm.RFP, -60, asm.R0, asm.Word),
	)
	// Tracepoint address fields are unaligned. Load IPv4/IPv6 bytes
	// individually so older BPF verifiers accept the context accesses.
	for index := 0; index < 4; index++ {
		instructions = append(instructions,
			asm.LoadMem(asm.R0, asm.R6, int16(31+index), asm.Byte),
			asm.StoreMem(asm.RFP, int16(-56+index), asm.R0, asm.Byte),
			asm.LoadMem(asm.R0, asm.R6, int16(35+index), asm.Byte),
			asm.StoreMem(asm.RFP, int16(-52+index), asm.R0, asm.Byte),
		)
	}
	for index := 0; index < 16; index++ {
		instructions = append(instructions,
			asm.LoadMem(asm.R0, asm.R6, int16(39+index), asm.Byte),
			asm.StoreMem(asm.RFP, int16(-48+index), asm.R0, asm.Byte),
			asm.LoadMem(asm.R0, asm.R6, int16(55+index), asm.Byte),
			asm.StoreMem(asm.RFP, int16(-32+index), asm.R0, asm.Byte),
		)
	}
	instructions = append(instructions,
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.LoadMapPtr(asm.R2, eventsFD),
		asm.LoadImm(asm.R3, 0xffffffff, asm.DWord),
		asm.Mov.Reg(asm.R4, asm.RFP),
		asm.Add.Imm(asm.R4, -80),
		asm.Mov.Imm(asm.R5, 64),
		asm.FnPerfEventOutput.Call(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	)
	return &ebpf.ProgramSpec{
		Name: "argus_tcp_state", Type: ebpf.TracePoint, License: "GPL",
		Instructions: instructions,
	}
}

func ebpfProgramSpec(eventsFD int, kind uint32) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{
		Name:    fmt.Sprintf("argus_tp_%d", kind),
		Type:    ebpf.TracePoint,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1),
			asm.Mov.Imm(asm.R1, int32(kind)),
			asm.StoreMem(asm.RFP, -16, asm.R1, asm.Word),
			asm.FnGetCurrentPidTgid.Call(),
			asm.StoreMem(asm.RFP, -12, asm.R0, asm.Word),
			asm.Mov.Reg(asm.R1, asm.R0),
			asm.RSh.Imm(asm.R1, 32),
			asm.StoreMem(asm.RFP, -8, asm.R1, asm.Word),
			asm.Mov.Imm(asm.R1, 0),
			asm.StoreMem(asm.RFP, -4, asm.R1, asm.Word),
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.LoadMapPtr(asm.R2, eventsFD),
			asm.LoadImm(asm.R3, 0xffffffff, asm.DWord),
			asm.Mov.Reg(asm.R4, asm.RFP),
			asm.Add.Imm(asm.R4, -16),
			asm.Mov.Imm(asm.R5, 16),
			asm.FnPerfEventOutput.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	}
}
