package rdpchannel

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

var (
	errInvalidTransferLine     = errors.New("invalid RDP file transfer line")
	errInvalidTransferTime     = errors.New("invalid RDP file transfer time")
	errInvalidTransferUID      = errors.New("invalid RDP file transfer UID")
	errInvalidTransferFilename = errors.New("invalid RDP file transfer filename")
)

var trustedChansrvExecutables = map[string]struct{}{
	"/usr/sbin/xrdp-chansrv":         {},
	"/usr/libexec/xrdp/xrdp-chansrv": {},
	"/usr/lib/xrdp/xrdp-chansrv":     {},
	"/usr/lib64/xrdp/xrdp-chansrv":   {},
}

type logSource struct {
	Key        string
	Path       string
	OpenPath   string
	FileID     string
	PID        int
	UID        uint32
	Executable string
	Display    int
	Cgroup     string
}

type discoveredLog struct {
	Source logSource
	Size   int64
}

func procUID(status []byte) (uint32, error) {
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) == 0 {
			break
		}
		value, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil {
			break
		}
		return uint32(value), nil
	}
	return 0, errors.New("process UID is unavailable")
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("file exceeds collection limit")
	}
	return raw, nil
}

func fileIdentity(info os.FileInfo) (string, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("unsupported file identity metadata")
	}
	return fmt.Sprintf("%d:%d", stat.Dev, stat.Ino), nil
}

func numericEntry(name string) (int, bool) {
	if name == "" {
		return 0, false
	}
	for _, value := range name {
		if value < '0' || value > '9' {
			return 0, false
		}
	}
	pid, err := strconv.Atoi(name)
	return pid, err == nil && pid > 0
}

// discoverLogs reports only log files currently opened by a process whose
// resolved executable is an installed xrdp-chansrv. It never walks user home
// directories or follows arbitrary paths from the file system.
func discoverLogs(procRoot string, maxDescriptors int) ([]discoveredLog, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]discoveredLog)
	descriptors := 0
	for _, entry := range entries {
		pid, ok := numericEntry(entry.Name())
		if !ok {
			continue
		}
		base := filepath.Join(procRoot, entry.Name())
		executable, err := os.Readlink(filepath.Join(base, "exe"))
		if err != nil {
			continue
		}
		if _, trusted := trustedChansrvExecutables[executable]; !trusted {
			continue
		}
		status, err := readBoundedFile(filepath.Join(base, "status"), 32<<10)
		if err != nil {
			continue
		}
		uid, err := procUID(status)
		if err != nil {
			continue
		}
		cgroupRaw, _ := readBoundedFile(filepath.Join(base, "cgroup"), 4096)
		cgroup := ""
		for _, line := range strings.Split(string(cgroupRaw), "\n") {
			if parts := strings.SplitN(strings.TrimSpace(line), ":", 3); len(parts) == 3 {
				cgroup = strings.TrimSpace(parts[2])
				break
			}
		}
		fdEntries, err := os.ReadDir(filepath.Join(base, "fd"))
		if err != nil {
			continue
		}
		for _, fd := range fdEntries {
			if descriptors >= maxDescriptors {
				break
			}
			descriptors++
			target, err := os.Readlink(filepath.Join(base, "fd", fd.Name()))
			if err != nil || !filepath.IsAbs(target) || strings.Contains(target, " (deleted)") {
				continue
			}
			display := chansrvDisplay(target)
			if display == 0 {
				continue
			}
			openPath := filepath.Join(base, "fd", fd.Name())
			info, err := os.Stat(openPath)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			identity, err := fileIdentity(info)
			if err != nil {
				continue
			}
			key := identity
			if existing, ok := byID[key]; ok && existing.Source.Path <= target {
				continue
			}
			byID[key] = discoveredLog{
				Source: logSource{
					Key: key, Path: target, OpenPath: openPath,
					FileID: identity, PID: pid, UID: uid,
					Executable: executable, Display: display, Cgroup: cgroup,
				},
				Size: info.Size(),
			}
		}
	}
	logs := make([]discoveredLog, 0, len(byID))
	for _, log := range byID {
		logs = append(logs, log)
	}
	sort.Slice(logs, func(i, j int) bool {
		if logs[i].Source.Path == logs[j].Source.Path {
			return logs[i].Source.PID < logs[j].Source.PID
		}
		return logs[i].Source.Path < logs[j].Source.Path
	})
	return logs, nil
}
