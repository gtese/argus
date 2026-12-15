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
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	sampleHeaderBytes = 48
	sampleDataBytes   = 216
	// OpenSSH 8.x may pass one ~32 KiB transport record per EVP_Cipher call.
	// Cover the full record while keeping the unrolled eBPF program below the
	// legacy 4096-instruction verifier limit.
	sampleMaxChunks  = 160
	sampleMaxCapture = sampleDataBytes * sampleMaxChunks
)

const (
	adapterSSLWrite uint32 = 1
	adapterEVP      uint32 = 2
	adapterGnuTLS   uint32 = 3
)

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

func (e captureEvent) adapter() string {
	switch e.Source {
	case adapterSSLWrite:
		return "ssl-write"
	case adapterEVP:
		return "evp-encrypt-update"
	case adapterGnuTLS:
		return "gnutls-record-send"
	default:
		return "unknown"
	}
}

type probeRuntime struct {
	reader       *perf.Reader
	progs        []*ebpf.Program
	maps         []*ebpf.Map
	links        []link.Link
	ssl          bool
	evp          bool
	gnutls       bool
	lost         atomic.Uint64
	queueDropped atomic.Uint64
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
	for _, program := range r.progs {
		if err := program.Close(); err != nil && first == nil {
			first = err
		}
	}
	for _, item := range r.maps {
		if err := item.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func startSSLWriteProbe(ctx context.Context, library, gnutlsLibrary string, sslTools, evpTools, gnutlsTools map[string]struct{}, out chan<- captureEvent) (*probeRuntime, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	events, err := ebpf.NewMap(&ebpf.MapSpec{Name: "argus_content", Type: ebpf.PerfEventArray})
	if err != nil {
		return nil, fmt.Errorf("create content perf map: %w", err)
	}
	runtime := &probeRuntime{maps: []*ebpf.Map{events}}
	fail := func(err error) (*probeRuntime, error) {
		_ = runtime.Close()
		return nil, err
	}
	reader, err := perf.NewReader(events, 32*os.Getpagesize())
	if err != nil {
		return fail(fmt.Errorf("create content perf reader: %w", err))
	}
	runtime.reader = reader

	var attachErrors []string
	if library != "" && len(sslTools) > 0 {
		sslAllowed, mapErr := newAllowedCommMap("argus_ssl_ok", sslTools)
		if mapErr != nil {
			return fail(mapErr)
		}
		runtime.maps = append(runtime.maps, sslAllowed)
		sslProgram, progErr := ebpf.NewProgram(captureProgramSpec("argus_ssl_write", events.FD(), sslAllowed.FD(), 104, 96, adapterSSLWrite))
		if progErr != nil {
			attachErrors = append(attachErrors, "SSL_write load: "+progErr.Error())
		} else if attachErr := attachUprobes(runtime, library, sslProgram, []string{"SSL_write", "SSL_write_ex"}); attachErr != nil {
			attachErrors = append(attachErrors, attachErr.Error())
			_ = sslProgram.Close()
		} else {
			runtime.progs = append(runtime.progs, sslProgram)
			runtime.ssl = true
		}
	}

	cryptoLibrary := findOpenSSLCryptoLibrary()
	if cryptoLibrary != "" {
		evpAllowed, mapErr := newAllowedCommMap("argus_evp_ok", evpTools)
		if mapErr != nil {
			return fail(mapErr)
		}
		runtime.maps = append(runtime.maps, evpAllowed)
		evpProgram, progErr := ebpf.NewProgram(captureProgramSpec("argus_evp_write", events.FD(), evpAllowed.FD(), 88, 72, adapterEVP))
		if progErr == nil {
			if attachErr := attachUprobes(runtime, cryptoLibrary, evpProgram, []string{"EVP_EncryptUpdate", "EVP_CipherUpdate"}); attachErr == nil {
				runtime.progs = append(runtime.progs, evpProgram)
				runtime.evp = true
			} else {
				_ = evpProgram.Close()
			}
		}
		// OpenSSH 8.x encrypts packet payloads through EVP_Cipher(), whose
		// input pointer and length are the third and fourth arguments.
		cipherProgram, cipherErr := ebpf.NewProgram(captureProgramSpec("argus_evp_cipher", events.FD(), evpAllowed.FD(), 96, 88, adapterEVP))
		if cipherErr == nil {
			if attachErr := attachUprobes(runtime, cryptoLibrary, cipherProgram, []string{"EVP_Cipher"}); attachErr == nil {
				runtime.progs = append(runtime.progs, cipherProgram)
				runtime.evp = true
			} else {
				_ = cipherProgram.Close()
			}
		} else {
			attachErrors = append(attachErrors, "EVP_Cipher load: "+cipherErr.Error())
		}
	}

	if gnutlsLibrary != "" && len(gnutlsTools) > 0 {
		gnutlsAllowed, mapErr := newAllowedCommMap("argus_gnutls_ok", gnutlsTools)
		if mapErr != nil {
			return fail(mapErr)
		}
		runtime.maps = append(runtime.maps, gnutlsAllowed)
		gnutlsProgram, progErr := ebpf.NewProgram(captureProgramSpec("argus_gnutls_send", events.FD(), gnutlsAllowed.FD(), 104, 96, adapterGnuTLS))
		if progErr != nil {
			attachErrors = append(attachErrors, "gnutls_record_send load: "+progErr.Error())
		} else if attachErr := attachUprobes(runtime, gnutlsLibrary, gnutlsProgram, []string{"gnutls_record_send"}); attachErr != nil {
			attachErrors = append(attachErrors, attachErr.Error())
			_ = gnutlsProgram.Close()
		} else {
			runtime.progs = append(runtime.progs, gnutlsProgram)
			runtime.gnutls = true
		}
	}
	if len(runtime.links) == 0 {
		if len(attachErrors) > 0 {
			return fail(fmt.Errorf("no supported plaintext boundary could be attached: %s", strings.Join(attachErrors, "; ")))
		}
		return fail(errors.New("no supported plaintext boundary was available"))
	}
	go func() {
		<-ctx.Done()
		_ = runtime.Close()
	}()
	go readCapturePerf(runtime, out)
	return runtime, nil
}

func newAllowedCommMap(name string, tools map[string]struct{}) (*ebpf.Map, error) {
	allowed, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: name, Type: ebpf.Hash, KeySize: 16, ValueSize: 1, MaxEntries: 64,
	})
	if err != nil {
		return nil, fmt.Errorf("create comm allowlist map: %w", err)
	}
	one := uint8(1)
	for tool := range tools {
		var key [16]byte
		copy(key[:], tool)
		if err := allowed.Update(key, one, ebpf.UpdateAny); err != nil {
			_ = allowed.Close()
			return nil, fmt.Errorf("populate comm allowlist: %w", err)
		}
	}
	return allowed, nil
}

func attachUprobes(runtime *probeRuntime, library string, program *ebpf.Program, symbols []string) error {
	executable, err := link.OpenExecutable(library)
	if err != nil {
		return fmt.Errorf("open %s: %w", library, err)
	}
	attachedCount := 0
	var firstErr error
	for _, symbol := range symbols {
		attached, attachErr := executable.Uprobe(symbol, program, nil)
		if attachErr != nil {
			if firstErr == nil {
				firstErr = attachErr
			}
			continue
		}
		runtime.links = append(runtime.links, attached)
		attachedCount++
	}
	if attachedCount == 0 {
		if firstErr == nil {
			firstErr = errors.New("no symbols attached")
		}
		return fmt.Errorf("attach uprobes in %s: %w", library, firstErr)
	}
	return nil
}

func readCapturePerf(runtime *probeRuntime, out chan<- captureEvent) {
	for {
		record, err := runtime.reader.Read()
		if err != nil {
			if errors.Is(err, perf.ErrClosed) {
				return
			}
			// Avoid a hot loop if the perf reader enters a persistent error state.
			time.Sleep(10 * time.Millisecond)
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
			PID:         int(binary.LittleEndian.Uint32(raw[0:4])),
			TotalLength: binary.LittleEndian.Uint32(raw[4:8]),
			StreamKey:   binary.LittleEndian.Uint32(raw[16:20]),
			Offset:      binary.LittleEndian.Uint32(raw[20:24]),
			Source:      binary.LittleEndian.Uint32(raw[12:16]),
			Comm:        strings.TrimRight(string(raw[24:40]), "\x00"),
			UID:         binary.LittleEndian.Uint32(raw[40:44]),
			GID:         binary.LittleEndian.Uint32(raw[44:48]),
			Data:        data,
		}
		zeroBytes(raw)
		select {
		case out <- event:
		default:
			runtime.queueDropped.Add(1)
			zeroBytes(data)
		}
	}
}

func captureProgramSpec(name string, eventsFD, allowedFD int, bufferOffset, lengthOffset int16, source uint32) *ebpf.ProgramSpec {
	ins := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.FnGetCurrentPidTgid.Call(),
		asm.StoreMem(asm.RFP, -264, asm.R0, asm.Word), // pid
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, -240),
		asm.Mov.Imm(asm.R2, 16),
		asm.FnGetCurrentComm.Call(),
		// Privacy boundary: reject before reading any application buffer.
		asm.LoadMapPtr(asm.R1, allowedFD),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -240),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "out"),
		asm.FnGetCurrentUidGid.Call(),
		asm.StoreMem(asm.RFP, -224, asm.R0, asm.DWord),
		asm.LoadMem(asm.R8, asm.R6, lengthOffset, asm.Word),
		asm.JSLE.Imm(asm.R8, 0, "out"),
		asm.StoreMem(asm.RFP, -260, asm.R8, asm.Word), // total length
		asm.LoadMem(asm.R9, asm.R6, bufferOffset, asm.DWord),
		asm.Mov.Imm(asm.R1, int32(source)),
		asm.StoreMem(asm.RFP, -252, asm.R1, asm.Word),
		asm.LoadMem(asm.R1, asm.R6, 112, asm.Word),
		asm.StoreMem(asm.RFP, -248, asm.R1, asm.Word),
	}
	// Initialize the reusable data stack slot once. Each perf record carries its
	// exact length, and the final stack frame is discarded on return.
	ins = append(ins, asm.Mov.Imm(asm.R1, 0))
	for offset := -sampleDataBytes; offset < 0; offset += 8 {
		ins = append(ins, asm.StoreMem(asm.RFP, int16(offset), asm.R1, asm.DWord))
	}
	for chunk := 0; chunk < sampleMaxChunks; chunk++ {
		offset := chunk * sampleDataBytes
		if offset > 0 {
			ins = append(ins,
				asm.Mov.Reg(asm.R1, asm.R8),
				asm.Add.Imm(asm.R1, -int32(offset)),
			)
		} else {
			ins = append(ins, asm.Mov.Reg(asm.R1, asm.R8))
		}
		clamp := fmt.Sprintf("clamp_%d", chunk)
		store := fmt.Sprintf("store_%d", chunk)
		ins = append(ins,
			asm.JSLE.Imm(asm.R1, 0, "out"),
			asm.Mov.Reg(asm.R2, asm.R1),
			asm.JGT.Imm(asm.R2, sampleDataBytes, clamp),
			asm.Ja.Label(store),
			asm.Mov.Imm(asm.R2, sampleDataBytes).WithSymbol(clamp),
			asm.StoreMem(asm.RFP, -256, asm.R2, asm.Word).WithSymbol(store),
			asm.Mov.Imm(asm.R1, int32(offset)),
			asm.StoreMem(asm.RFP, -244, asm.R1, asm.Word),
			asm.Mov.Reg(asm.R3, asm.R9),
		)
		if offset > 0 {
			ins = append(ins, asm.Add.Imm(asm.R3, int32(offset)))
		}
		ins = append(ins,
			asm.Mov.Reg(asm.R1, asm.RFP),
			asm.Add.Imm(asm.R1, -sampleDataBytes),
			asm.FnProbeRead.Call(),
			asm.JNE.Imm(asm.R0, 0, "out"),
			asm.Mov.Reg(asm.R1, asm.R6),
			asm.LoadMapPtr(asm.R2, eventsFD),
			asm.LoadImm(asm.R3, 0xffffffff, asm.DWord),
			asm.Mov.Reg(asm.R4, asm.RFP),
			asm.Add.Imm(asm.R4, -264),
			asm.Mov.Imm(asm.R5, sampleHeaderBytes+sampleDataBytes),
			asm.FnPerfEventOutput.Call(),
		)
	}
	ins = append(ins,
		asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
		asm.Return(),
	)
	return &ebpf.ProgramSpec{Name: name, Type: ebpf.Kprobe, License: "GPL", Instructions: ins}
}
