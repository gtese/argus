package rdpchannel

import (
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	chansrvLogNamePattern = regexp.MustCompile(`^xrdp-chansrv\.([0-9]{1,4})\.log$`)
	transferLinePattern   = regexp.MustCompile(`^\[([^]]+)\]\s+\[INFO\s*\]\s+(S2C|C2S): Transferred a file: filename=(.*), uid=([0-9]+)\s*$`)
	displayPattern        = regexp.MustCompile(`session is available on display ([0-9]{1,4}) for user ([^\s]+)`)
)

type FileTransfer struct {
	Timestamp time.Time
	Direction string
	Filename  string
	UID       uint32
}

type SessionContext struct {
	Display      int
	Username     string
	RemoteIP     string
	RemotePort   uint16
	ComputerName string
}

// ParseTransferLine accepts only xrdp-chansrv's explicit file-transfer audit
// lines. Ordinary channel and clipboard text messages are ignored.
func ParseTransferLine(line string) (FileTransfer, bool, error) {
	line = strings.TrimRight(line, "\r\n")
	if !strings.Contains(line, "Transferred a file:") {
		return FileTransfer{}, false, nil
	}
	match := transferLinePattern.FindStringSubmatch(line)
	if len(match) != 5 {
		return FileTransfer{}, false, errInvalidTransferLine
	}
	observedAt, err := time.Parse("2006-01-02T15:04:05.999999999-0700", match[1])
	if err != nil {
		return FileTransfer{}, false, errInvalidTransferTime
	}
	uid, err := strconv.ParseUint(match[4], 10, 32)
	if err != nil {
		return FileTransfer{}, false, errInvalidTransferUID
	}
	filename := match[3]
	if !validFilename(filename) {
		return FileTransfer{}, false, errInvalidTransferFilename
	}
	return FileTransfer{
		Timestamp: observedAt.UTC(), Direction: match[2],
		Filename: filename, UID: uint32(uid),
	}, true, nil
}

func validFilename(filename string) bool {
	if filename == "" || len(filename) > 4096 || !filepath.IsAbs(filename) || filepath.Clean(filename) != filename {
		return false
	}
	for _, value := range filename {
		if value == 0 || value == '\r' || value == '\n' || value == '\t' {
			return false
		}
	}
	return true
}

func chansrvDisplay(path string) int {
	match := chansrvLogNamePattern.FindStringSubmatch(filepath.Base(path))
	if len(match) != 2 {
		return 0
	}
	value, _ := strconv.Atoi(match[1])
	return value
}

func parseLoggedPeer(value string) (string, uint16, bool) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") {
		if end := strings.LastIndex(value, "]:"); end > 1 {
			port, err := strconv.ParseUint(value[end+2:], 10, 16)
			if err != nil || port == 0 {
				return "", 0, false
			}
			addrText := strings.TrimPrefix(value[1:end], "::ffff:")
			addr, err := netip.ParseAddr(addrText)
			if err != nil {
				return "", 0, false
			}
			return addr.Unmap().String(), uint16(port), true
		}
	}
	return "", 0, false
}

func parseAcceptedPeer(line string) (string, uint16, bool) {
	const marker = "connection accepted from "
	index := strings.Index(line, marker)
	if index < 0 {
		return "", 0, false
	}
	return parseLoggedPeer(line[index+len(marker):])
}

// ParseXRDPContexts reconstructs display-to-client attribution from the
// root-owned xrdp protocol log. It intentionally extracts only display,
// account, peer and client computer name.
func ParseXRDPContexts(raw []byte) map[int]SessionContext {
	sessions := make(map[int]SessionContext)
	var pending SessionContext
	currentDisplay := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if remoteIP, remotePort, ok := parseAcceptedPeer(line); ok {
			pending = SessionContext{RemoteIP: remoteIP, RemotePort: remotePort}
			currentDisplay = 0
			continue
		}
		if marker := "Connected client computer name: "; strings.Contains(line, marker) {
			value := strings.TrimSpace(line[strings.Index(line, marker)+len(marker):])
			if value != "" && len(value) <= 255 {
				pending.ComputerName = value
			}
			continue
		}
		if marker := "Performing login request for "; strings.Contains(line, marker) {
			value := strings.TrimSpace(line[strings.Index(line, marker)+len(marker):])
			if value != "" && len(value) <= 255 {
				pending.Username = value
			}
			continue
		}
		if match := displayPattern.FindStringSubmatch(line); len(match) == 3 {
			display, err := strconv.Atoi(match[1])
			if err == nil && display > 0 {
				currentDisplay = display
				context := pending
				context.Display = display
				context.Username = match[2]
				sessions[display] = context
			}
			continue
		}
		if marker := "lib_mod_log_peer:"; currentDisplay > 0 && strings.Contains(line, marker) {
			if markerIndex := strings.Index(line, "client=["); markerIndex >= 0 {
				if remoteIP, remotePort, ok := parseLoggedPeer(line[markerIndex+len("client="):]); ok {
					context := sessions[currentDisplay]
					context.RemoteIP, context.RemotePort = remoteIP, remotePort
					sessions[currentDisplay] = context
				}
			}
		}
	}
	return sessions
}
