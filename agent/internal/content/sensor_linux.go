//go:build linux

package content

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	sampleHeaderBytes = 48
	sampleDataBytes   = 216
)

type captureEvent struct {
	PID       int
	StreamKey uint32
	Comm      string
	UID       uint32
	GID       uint32
	Data      []byte
}

type probeRuntime struct {
	reader *perf.Reader
	prog   *ebpf.Program
	links  []link.Link
	lost   atomic.Uint64
}

func (r *probeRuntime) Close() error {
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
	if r.prog != nil {
		if err := r.prog.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func startSSLWriteProbe(ctx context.Context, library string, out chan<- captureEvent) (*probeRuntime, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	events, err := ebpf.NewMap(&ebpf.MapSpec{Name: "argus_content", Type: ebpf.PerfEventArray})
	if err != nil {
		return nil, fmt.Errorf("create content perf map: %w", err)
	}
	defer events.Close()
	reader, err := perf.NewReader(events, 8*os.Getpagesize())
	if err != nil {
		return nil, fmt.Errorf("create content perf reader: %w", err)
	}
	program, err := ebpf.NewProgram(sslWriteProgramSpec(events.FD()))
	if err != nil {
		_ = reader.Close()
		return nil, fmt.Errorf("load SSL_write uprobe: %w", err)
	}
	executable, err := link.OpenExecutable(library)
	if err != nil {
		_ = program.Close()
		_ = reader.Close()
		return nil, fmt.Errorf("open SSL library: %w", err)
	}
	var links []link.Link
	for _, symbol := range []string{"SSL_write", "SSL_write_ex"} {
		attached, attachErr := executable.Uprobe(symbol, program, nil)
		if attachErr != nil {
			if errors.Is(attachErr, link.ErrNoSymbol) {
				continue
			}
			for _, existing := range links {
				_ = existing.Close()
			}
			_ = program.Close()
			_ = reader.Close()
			return nil, fmt.Errorf("attach %s uprobe: %w", symbol, attachErr)
		}
		links = append(links, attached)
	}
	if len(links) == 0 {
		_ = program.Close()
		_ = reader.Close()
		return nil, errors.New("neither SSL_write nor SSL_write_ex exists in OpenSSL library")
	}
	runtime := &probeRuntime{reader: reader, prog: program, links: links}
	go func() {
		<-ctx.Done()
		_ = runtime.Close()
	}()
	go func() {
		for {
			record, err := reader.Read()
			if err != nil {
				if errors.Is(err, perf.ErrClosed) {
					return
				}
				continue
			}
			raw := record.RawSample
			if record.LostSamples > 0 {
				runtime.lost.Add(record.LostSamples)
			}
			if len(raw) < sampleHeaderBytes {
				zeroBytes(raw)
				continue
			}
			length := int(binary.LittleEndian.Uint32(raw[8:12]))
			if length <= 0 || length > sampleDataBytes || len(raw) < sampleHeaderBytes+length {
				zeroBytes(raw)
				continue
			}
			data := append([]byte(nil), raw[sampleHeaderBytes:sampleHeaderBytes+length]...)
			event := captureEvent{
				PID:       int(binary.LittleEndian.Uint32(raw[0:4])),
				StreamKey: binary.LittleEndian.Uint32(raw[16:20]),
				Comm:      strings.TrimRight(string(raw[24:40]), "\x00"),
				UID:       binary.LittleEndian.Uint32(raw[40:44]),
				GID:       binary.LittleEndian.Uint32(raw[44:48]),
				Data:      data,
			}
			zeroBytes(raw)
			select {
			case out <- event:
			default:
				for i := range data {
					data[i] = 0
				}
			}
		}
	}()
	return runtime, nil
}

func sslWriteProgramSpec(eventsFD int) *ebpf.ProgramSpec {
	ins := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.Mov.Imm(asm.R1, 0),
		asm.StoreMem(asm.RFP, -264, asm.R1, asm.Word),
		asm.StoreMem(asm.RFP, -260, asm.R1, asm.Word),
		asm.StoreMem(asm.RFP, -256, asm.R1, asm.Word),
		asm.StoreMem(asm.RFP, -252, asm.R1, asm.Word),
		asm.StoreMem(asm.RFP, -248, asm.R1, asm.Word),
		asm.StoreMem(asm.RFP, -244, asm.R1, asm.Word),
		asm.FnGetCurrentPidTgid.Call(),
		asm.StoreMem(asm.RFP, -264, asm.R0, asm.Word),
		asm.Mov.Reg(asm.R2, asm.R0),
		asm.RSh.Imm(asm.R2, 32),
		asm.StoreMem(asm.RFP, -260, asm.R2, asm.Word),
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, -240),
		asm.Mov.Imm(asm.R2, 16),
		asm.FnGetCurrentComm.Call(),
		asm.FnGetCurrentUidGid.Call(),
		asm.StoreMem(asm.RFP, -224, asm.R0, asm.Word),
		asm.Mov.Reg(asm.R2, asm.R0),
		asm.RSh.Imm(asm.R2, 32),
		asm.StoreMem(asm.RFP, -220, asm.R2, asm.Word),
		asm.LoadMem(asm.R7, asm.R6, 96, asm.Word), // num
		asm.JLE.Imm(asm.R7, 0, "out"),
		asm.JGT.Imm(asm.R7, sampleDataBytes, "clamp"),
		asm.Ja.Label("zero"),
		asm.Mov.Imm(asm.R7, sampleDataBytes).WithSymbol("clamp"),
		asm.Ja.Label("zero"),
		asm.Mov.Imm(asm.R1, 0).WithSymbol("zero"),
	}
	// Mark the bounded sample area initialized before bpf_probe_read.
	for offset := -sampleDataBytes; offset < 0; offset += 8 {
		store := asm.StoreMem(asm.RFP, int16(offset), asm.R1, asm.DWord)
		ins = append(ins, store)
	}
	ins = append(ins,
		asm.Mov.Reg(asm.R1, asm.R7),
		asm.StoreMem(asm.RFP, -256, asm.R1, asm.Word), // length
		asm.Mov.Imm(asm.R1, 1),
		asm.StoreMem(asm.RFP, -252, asm.R1, asm.Word), // source SSL_write
		asm.LoadMem(asm.R8, asm.R6, 112, asm.Word),   // SSL* low word as stream key
		asm.StoreMem(asm.RFP, -248, asm.R8, asm.Word),
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, -sampleDataBytes),
		asm.Mov.Reg(asm.R2, asm.R7),
		asm.LoadMem(asm.R3, asm.R6, 104, asm.DWord), // buf
		asm.FnProbeRead.Call(),
		asm.JSGT.Imm(asm.R0, 0, "out"),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.LoadMapPtr(asm.R2, eventsFD),
		asm.LoadImm(asm.R3, 0xffffffff, asm.DWord),
		asm.Mov.Reg(asm.R4, asm.RFP),
		asm.Add.Imm(asm.R4, -264),
		asm.Mov.Imm(asm.R5, sampleHeaderBytes+sampleDataBytes),
		asm.FnPerfEventOutput.Call(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
		asm.Return(),
	)
	return &ebpf.ProgramSpec{
		Name: "argus_ssl_write", Type: ebpf.Kprobe, License: "GPL", Instructions: ins,
	}
}
