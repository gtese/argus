package behavior

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gtese/argus/agent/internal/identity"
	v1 "github.com/gtese/argus/contracts/v1"
)

var (
	acceptedLine = regexp.MustCompile(`Accepted (\S+) for ([^ ]+) from ([^ ]+) port ([0-9]+)`)
	failedLine   = regexp.MustCompile(`Failed (\S+) for (?:invalid user )?([^ ]+) from ([^ ]+) port ([0-9]+)`)
	closedLine   = regexp.MustCompile(`session closed for user ([^ ]+)`)
	disconnect   = regexp.MustCompile(`Disconnected from user ([^ ]+) ([^ ]+) port ([0-9]+)`)
	sudoLine     = regexp.MustCompile(`sudo:\s+([^ ]+)\s*:\s*TTY=([^ ;]+)\s*;\s*PWD=(.*?)\s*;\s*USER=([^ ;]+)\s*;\s*COMMAND=(.*)$`)
)

type authTailer struct {
	path         string
	readExisting bool
	initialized  bool
	offset       int64
	info         os.FileInfo
	remainder    []byte
	truncated    bool
}

func newAuthTailer(path string, readExisting bool) *authTailer {
	return &authTailer{path: path, readExisting: readExisting}
}

func (t *authTailer) poll(now time.Time) ([]Record, error) {
	info, err := os.Stat(t.path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("authentication log is not a regular file")
	}
	if !t.initialized {
		t.initialized = true
		t.info = info
		if !t.readExisting {
			t.offset = info.Size()
			return nil, nil
		}
	}
	if t.info == nil || !os.SameFile(t.info, info) || info.Size() < t.offset {
		t.offset = 0
		t.remainder = nil
		t.info = info
	}
	if info.Size() == t.offset {
		return nil, nil
	}
	file, err := os.Open(t.path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if _, err := file.Seek(t.offset, io.SeekStart); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, DefaultMaxFileBytes))
	if err != nil {
		return nil, err
	}
	t.offset += int64(len(raw))
	data := append(t.remainder, raw...)
	lines := bytes.Split(data, []byte{'\n'})
	if len(lines) > 0 && len(lines[len(lines)-1]) > 0 {
		t.remainder = append([]byte(nil), lines[len(lines)-1]...)
		if len(t.remainder) > 8192 {
			t.remainder = append([]byte(nil), t.remainder[len(t.remainder)-8192:]...)
			t.truncated = true
		}
		lines = lines[:len(lines)-1]
	} else {
		t.remainder = nil
	}
	var records []Record
	for _, line := range lines {
		if len(line) > 8192 {
			line = line[:8192]
		}
		if record, ok := parseAuthLine(string(line), now); ok {
			records = append(records, record)
		}
	}
	return records, nil
}

func parseAuthLine(line string, now time.Time) (Record, bool) {
	if match := acceptedLine.FindStringSubmatch(line); len(match) == 5 {
		user := cleanValue(match[2])
		source := cleanValue(match[3])
		port := cleanValue(match[4])
		return Record{
			ObservedAt: now,
			Kind:       v1.EventKindSessionStart,
			Actor: &v1.Actor{
				Username:  user,
				SessionID: "ssh:" + source + ":" + port,
			},
			Attributes: map[string]string{
				"service":     "sshd",
				"auth_method": cleanValue(match[1]),
				"source_ip":   source,
				"source_port": port,
			},
		}, true
	}
	if match := failedLine.FindStringSubmatch(line); len(match) == 5 {
		return Record{
			ObservedAt: now,
			Kind:       v1.EventKindAuthFailure,
			Actor:      &v1.Actor{Username: cleanValue(match[2])},
			Attributes: map[string]string{
				"service":     "sshd",
				"auth_method": cleanValue(match[1]),
				"source_ip":   cleanValue(match[3]),
				"source_port": cleanValue(match[4]),
				"outcome":     "failed",
			},
		}, true
	}
	if match := disconnect.FindStringSubmatch(line); len(match) == 4 {
		return Record{
			ObservedAt: now,
			Kind:       v1.EventKindSessionEnd,
			Actor:      &v1.Actor{Username: cleanValue(match[1])},
			Attributes: map[string]string{
				"service":     "sshd",
				"source_ip":   cleanValue(match[2]),
				"source_port": cleanValue(match[3]),
			},
		}, true
	}
	if match := closedLine.FindStringSubmatch(line); len(match) == 2 {
		return Record{
			ObservedAt: now,
			Kind:       v1.EventKindSessionEnd,
			Actor:      &v1.Actor{Username: cleanValue(match[1])},
			Attributes: map[string]string{"service": "sshd"},
		}, true
	}
	if match := sudoLine.FindStringSubmatch(line); len(match) == 6 {
		args := []string{"sudo"}
		args = append(args, strings.Fields(cleanValue(match[5]))...)
		if len(args) > DefaultMaxArgs {
			args = args[:DefaultMaxArgs]
		}
		args = v1.RedactArgs(args)
		return Record{
			ObservedAt: now,
			Kind:       v1.EventKindSudoExec,
			Actor:      &v1.Actor{Username: cleanValue(match[1])},
			Process: &v1.Process{
				Executable: "/usr/bin/sudo",
				Args:       args,
				WorkDir:    cleanValue(match[3]),
			},
			Attributes: map[string]string{
				"target_user": cleanValue(match[4]),
				"tty":         cleanValue(match[2]),
			},
		}, true
	}
	return Record{}, false
}

func (c *LinuxCollector) resolveAuthRecords(records []Record) {
	if c.accounts == nil {
		return
	}
	for index := range records {
		actor := records[index].Actor
		if actor == nil {
			continue
		}
		if actor.Username == "" {
			continue
		}
		username := cleanValue(actor.Username)
		var account identity.Account
		if uid, ok := numericAccountUID(username); ok {
			account = c.accounts.ResolveUID(uid)
		} else {
			account = c.accounts.ResolveUsername(username)
		}
		actor.AccountSource = account.Source
		if actor.AccountSource == "" {
			actor.AccountSource = identity.SourceUnknown
		}
		if account.Known {
			actor.Username = account.Username
			actor.UID = account.UID
			if actor.EUID == 0 {
				actor.EUID = account.UID
			}
		}
	}
}

func numericAccountUID(username string) (uint32, bool) {
	value, ok := strings.CutPrefix(username, "uid:")
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(parsed), true
}

func cleanValue(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	if len(value) > 1024 {
		value = value[:1024]
	}
	return value
}
