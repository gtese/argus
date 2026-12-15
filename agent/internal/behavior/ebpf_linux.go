//go:build linux

package behavior

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
	go func() {
		for {
			record, err := reader.Read()
			if err != nil {
				if errors.Is(err, perf.ErrClosed) {
					return
				}
				continue
			}
			if len(record.RawSample) < 16 {
				if record.LostSamples > 0 {
					select {
					case out <- ebpfObservation{Lost: record.LostSamples, ObservedAt: time.Now()}:
					default:
					}
				}
				continue
			}
			observation := ebpfObservation{
				Kind:       binary.LittleEndian.Uint32(record.RawSample[0:4]),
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
