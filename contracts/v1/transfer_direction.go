package v1

import (
	"encoding/json"
	"path/filepath"
	"strings"
)

func EventRemoteTransferDirection(attributes map[string]string) TransferDirection {
	raw := strings.TrimSpace(attributes["transfer_args"])
	if raw == "" {
		return TransferDirectionUnknown
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		return TransferDirectionUnknown
	}
	return RemoteTransferDirection(attributes["transfer_process"], args)
}

type TransferDirection string

const (
	TransferDirectionUnknown TransferDirection = "unknown"
	TransferDirectionInbound TransferDirection = "inbound"
	TransferDirectionReturn  TransferDirection = "return"
)

// RemoteTransferDirection classifies file-transfer tools observed below an
// SSH session. Inbound operations remain represented by process.exec audit
// records, but must not be labelled as data returned to the SSH client.
func RemoteTransferDirection(process string, args []string) TransferDirection {
	switch strings.ToLower(filepath.Base(process)) {
	case "rsync":
		for _, arg := range args[1:] {
			if arg == "--sender" {
				return TransferDirectionReturn
			}
		}
		// A remote rsync receiver (and an interactive client-side rsync child)
		// receives data; SSH socket output is protocol acknowledgement noise.
		return TransferDirectionInbound
	case "scp", "scp-server":
		return scpTransferDirection(args)
	case "tar":
		return tarTransferDirection(args)
	case "zip":
		return zipTransferDirection(args)
	default:
		return TransferDirectionUnknown
	}
}

func scpTransferDirection(args []string) TransferDirection {
	source, sink := false, false
	for _, arg := range args[1:] {
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "--") {
			continue
		}
		flags := strings.TrimPrefix(arg, "-")
		source = source || strings.Contains(flags, "f")
		sink = sink || strings.Contains(flags, "t")
	}
	if source && !sink {
		return TransferDirectionReturn
	}
	if sink && !source {
		return TransferDirectionInbound
	}
	return TransferDirectionUnknown
}

func tarTransferDirection(args []string) TransferDirection {
	create, extract, list, archive := false, false, false, ""
	for index := 1; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "--") {
			name := strings.TrimPrefix(arg, "--")
			switch {
			case name == "create":
				create = true
			case name == "extract", name == "get":
				extract = true
			case name == "list":
				list = true
			case name == "append", name == "update", name == "delete":
				extract = true
			case name == "file" && index+1 < len(args):
				index++
				archive = args[index]
			case strings.HasPrefix(name, "file="):
				archive = strings.TrimPrefix(name, "file=")
			}
			continue
		}
		if isTarOperandOption(arg) && index+1 < len(args) {
			index++
			continue
		}
		dashed := strings.HasPrefix(arg, "-")
		token := strings.TrimLeft(arg, "-")
		if token == "" || (!dashed && index != 1) || !isTarOptionCluster(token) {
			continue
		}
		for position, flag := range token {
			switch flag {
			case 'c':
				create = true
			case 'x':
				extract = true
			case 't':
				list = true
			case 'r', 'u':
				extract = true
			case 'f':
				if position+1 < len(token) {
					archive = token[position+1:]
					goto optionsParsed
				} else if index+1 < len(args) {
					index++
					archive = args[index]
				}
			}
		}
	optionsParsed:
	}
	if extract || list {
		return TransferDirectionInbound
	}
	if create {
		if archive == "-" || archive == "/dev/stdout" {
			return TransferDirectionReturn
		}
		if archive != "" {
			// Creating or updating a local archive is not an SSH return.
			return TransferDirectionInbound
		}
	}
	return TransferDirectionUnknown
}

func isTarOperandOption(arg string) bool {
	switch arg {
	case "-C", "--directory", "-b", "--blocking-factor", "-T", "--files-from",
		"-X", "--exclude-from", "--exclude", "--transform", "--owner", "--group",
		"--mode", "--mtime", "--use-compress-program", "-I":
		return true
	default:
		return false
	}
}

func isTarOptionCluster(value string) bool {
	if value == "" {
		return false
	}
	for _, flag := range value {
		if !strings.ContainsRune("ctxrufzjJvkapPmWwSOhlpgbB", flag) {
			return false
		}
	}
	return true
}

func zipTransferDirection(args []string) TransferDirection {
	for _, arg := range args[1:] {
		if arg == "--" {
			break
		}
		if arg == "-" || arg == "/dev/stdout" {
			return TransferDirectionReturn
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		// zip writes a regular archive file locally; console progress emitted
		// over SSH is not a file return.
		return TransferDirectionInbound
	}
	return TransferDirectionUnknown
}
