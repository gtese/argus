package behavior

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	maxObservedTransferFiles = 16
	openReadOnlyMask         = 0x3
	openCreateFlag           = 0x40
	openTruncateFlag         = 0x200
	openDirectoryFlag        = 0x10000
	openPathFlag             = 0x200000
)

type transferFileMetadata struct {
	Name      string
	Size      uint64
	SizeKnown bool
	Observed  time.Time
}

func decodeOpenatSample(sample []byte, lost uint64, now time.Time) (ebpfObservation, bool) {
	if len(sample) < 288 {
		return ebpfObservation{}, false
	}
	pathBytes := sample[16:272]
	index := bytes.IndexByte(pathBytes, 0)
	if index <= 0 {
		return ebpfObservation{}, false
	}
	pathBytes = pathBytes[:index]
	filePath := strings.TrimSpace(string(pathBytes))
	if filePath == "" {
		return ebpfObservation{}, false
	}
	return ebpfObservation{
		Kind:      ebpfEventOpen,
		PID:       binary.LittleEndian.Uint32(sample[4:8]),
		TGID:      binary.LittleEndian.Uint32(sample[8:12]),
		OpenFlags: binary.LittleEndian.Uint32(sample[12:16]),
		FilePath:  filePath, Lost: lost, ObservedAt: now,
	}, true
}

func isReadOnlyTransferOpen(flags uint32) bool {
	if flags&openReadOnlyMask != 0 {
		return false
	}
	return flags&(openCreateFlag|openTruncateFlag|openDirectoryFlag|openPathFlag) == 0
}

func isTransferCandidatePath(value string) bool {
	if value == "" || !filepath.IsAbs(value) {
		return false
	}
	clean := filepath.Clean(value)
	for _, prefix := range []string{"/etc/", "/usr/", "/lib/", "/lib64/", "/proc/", "/sys/", "/dev/", "/run/"} {
		if clean == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(clean, prefix) {
			return false
		}
	}
	return true
}

func resolveOpenRegularFileSize(procRoot string, pid int, basename string) (uint64, bool) {
	if pid <= 0 || basename == "" || basename == "." || basename == ".." {
		return 0, false
	}
	base := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(base)
	if err != nil {
		return 0, false
	}
	if len(entries) > 512 {
		entries = entries[:512]
	}
	for _, entry := range entries {
		fd := entry.Name()
		if _, err := strconv.ParseUint(fd, 10, 32); err != nil {
			continue
		}
		fdPath := filepath.Join(base, fd)
		rawFlags, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "fdinfo", fd))
		if err != nil || !fdinfoReadOnly(rawFlags) {
			continue
		}
		target, err := os.Readlink(fdPath)
		if err != nil || filepath.Base(target) != basename || !isTransferCandidatePath(target) {
			continue
		}
		info, err := os.Stat(fdPath)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 0 {
			continue
		}
		return uint64(info.Size()), true
	}
	return 0, false
}

func fdinfoReadOnly(raw []byte) bool {
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "flags:") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, "flags:"))
		flags, err := strconv.ParseUint(value, 8, 32)
		if err != nil {
			return false
		}
		return isReadOnlyTransferOpen(uint32(flags))
	}
	return false
}

func moveTransferFileMetadata(dst *[]transferFileMetadata, item transferFileMetadata) {
	if item.Name == "" {
		return
	}
	for index := range *dst {
		if (*dst)[index].Name == item.Name {
			if item.SizeKnown {
				(*dst)[index].Size = item.Size
				(*dst)[index].SizeKnown = true
				(*dst)[index].Observed = item.Observed
			}
			return
		}
	}
	if len(*dst) >= maxObservedTransferFiles {
		copy(*dst, (*dst)[1:])
		*dst = (*dst)[:len(*dst)-1]
	}
	*dst = append(*dst, item)
}

func (c *LinuxCollector) observeTransferOpen(observation ebpfObservation) {
	if !isReadOnlyTransferOpen(observation.OpenFlags) || !isTransferCandidatePath(observation.FilePath) {
		return
	}
	pid := int(observation.TGID)
	if pid <= 0 {
		pid = int(observation.PID)
	}
	if pid <= 0 {
		return
	}
	name := filepath.Base(filepath.Clean(observation.FilePath))
	if len(name) == 0 || len(name) > 255 {
		return
	}
	c.sessionMu.Lock()
	parent := c.transferProcessParents[pid]
	c.sessionMu.Unlock()
	if parent <= 0 {
		return
	}
	observedAt := observation.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = c.opts.Now().UTC()
	}
	go c.captureTransferFileMetadata(pid, parent, name, observedAt)
}

func (c *LinuxCollector) captureTransferFileMetadata(pid, parent int, name string, observedAt time.Time) {
	var size uint64
	known := false
	for attempt := 0; attempt < 30; attempt++ {
		if value, ok := resolveOpenRegularFileSize(c.opts.ProcRoot, pid, name); ok {
			size, known = value, true
			break
		}
		time.Sleep(time.Millisecond)
	}
	item := transferFileMetadata{Name: cleanValue(name), Size: size, SizeKnown: known, Observed: observedAt}
	if item.Name == "" {
		return
	}
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.sessionTransferFiles == nil {
		c.sessionTransferFiles = make(map[int][]transferFileMetadata)
	}
	files := c.sessionTransferFiles[parent]
	moveTransferFileMetadata(&files, item)
	c.sessionTransferFiles[parent] = files
}

func fileSizeText(value transferFileMetadata) string {
	if !value.SizeKnown {
		return ""
	}
	return strconv.FormatUint(value.Size, 10)
}

func transferFileAttributes(files []transferFileMetadata) map[string]string {
	attributes := make(map[string]string)
	if len(files) == 0 {
		return attributes
	}
	if len(files) == 1 {
		attributes["file_name"] = cleanValue(files[0].Name)
		if size := fileSizeText(files[0]); size != "" {
			attributes["file_size_bytes"] = size
		}
		return attributes
	}
	names := make([]string, 0, len(files))
	sizes := make([]string, 0, len(files))
	for _, file := range files {
		names = append(names, cleanValue(file.Name))
		if size := fileSizeText(file); size != "" {
			sizes = append(sizes, size)
		} else {
			sizes = append(sizes, "")
		}
	}
	attributes["file_names"] = strings.Join(names, "|")
	if len(sizes) > 0 {
		attributes["file_sizes_bytes"] = strings.Join(sizes, "|")
	}
	return attributes
}
