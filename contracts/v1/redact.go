package v1

import (
	"net/url"
	"regexp"
	"strings"
)

var embeddedSecretAssignment = regexp.MustCompile(
	`(?i)(token|secret|password|passwd|pwd|api[_-]?key|access[_-]?token|authorization|credential)(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s&,;]+)`,
)

type pendingRedaction uint8

const (
	pendingNone pendingRedaction = iota
	pendingSecret
	pendingUserCredential
)

func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	pending := pendingNone
	inPEM := false
	for i, arg := range args {
		if inPEM {
			if strings.Contains(arg, "-----END ") {
				inPEM = false
			}
			out[i] = "[REDACTED]"
			continue
		}
		if pending == pendingSecret {
			out[i] = "[REDACTED]"
			pending = pendingNone
			continue
		}
		if pending == pendingUserCredential {
			out[i] = redactUserCredential(arg)
			pending = pendingNone
			continue
		}
		if strings.Contains(arg, "-----BEGIN ") && strings.Contains(arg, "PRIVATE KEY-----") {
			out[i], inPEM = redactPEMArgument(arg)
			continue
		}

		if key, value, hasValue := strings.Cut(arg, "="); hasValue && isAssignmentKey(key) {
			if isUserCredentialName(key) {
				out[i] = key + "=" + redactUserCredential(value)
				continue
			}
			if isSensitiveName(key) {
				out[i] = key + "=[REDACTED]"
				continue
			}
		}
		if strings.HasPrefix(arg, "-") && isUserCredentialName(arg) {
			out[i] = arg
			pending = pendingUserCredential
			continue
		}
		if strings.HasPrefix(arg, "-") && isSensitiveName(arg) {
			out[i] = arg
			pending = pendingSecret
			continue
		}
		if parsed, err := url.Parse(arg); err == nil && parsed.IsAbs() && (parsed.User != nil || parsed.RawQuery != "") {
			if parsed.User != nil {
				parsed.User = url.User("[REDACTED]")
			}
			values := parsed.Query()
			for name := range values {
				if isSensitiveQueryName(name) {
					values.Set(name, "[REDACTED]")
				}
			}
			parsed.RawQuery = values.Encode()
			out[i] = parsed.String()
			continue
		}
		out[i] = redactEmbeddedAssignments(arg)
	}
	return out
}

func redactEmbeddedAssignments(value string) string {
	return embeddedSecretAssignment.ReplaceAllStringFunc(value, func(match string) string {
		parts := embeddedSecretAssignment.FindStringSubmatch(match)
		replacement := "[" + "REDACTED" + "]"
		if len(parts[3]) >= 2 && (parts[3][0] == '"' || parts[3][0] == '\'') {
			replacement = string(parts[3][0]) + replacement + string(parts[3][0])
		}
		return parts[1] + parts[2] + replacement
	})
}

func isAssignmentKey(key string) bool {
	if key == "" {
		return false
	}
	if strings.HasPrefix(key, "-") {
		if len(key) == 1 {
			return false
		}
		for _, r := range key[1:] {
			if !isIdentifierRune(r) && r != '-' {
				return false
			}
		}
		return true
	}
	for i, r := range key {
		if i == 0 {
			if !isASCIILetter(r) && r != '_' {
				return false
			}
			continue
		}
		if !isIdentifierRune(r) {
			return false
		}
	}
	return true
}

func isIdentifierRune(r rune) bool {
	return isASCIILetter(r) || (r >= '0' && r <= '9') || r == '_'
}

func isASCIILetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isSensitiveName(name string) bool {
	lower := strings.ToLower(name)
	for _, marker := range []string{
		"token", "key", "secret", "password", "passwd", "passphrase",
		"authorization", "credential",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return lower == "-p"
}

func isUserCredentialName(name string) bool {
	lower := strings.ToLower(name)
	return lower == "-u" || lower == "--user"
}

func redactUserCredential(value string) string {
	username, _, hasPassword := strings.Cut(value, ":")
	if !hasPassword {
		return value
	}
	return username + ":[REDACTED]"
}

func redactPEMArgument(arg string) (string, bool) {
	var out strings.Builder
	rest := arg
	for {
		beginStart := strings.Index(rest, "-----BEGIN ")
		if beginStart < 0 {
			out.WriteString(rest)
			return out.String(), false
		}

		headerValueStart := beginStart + len("-----BEGIN ")
		headerClose := strings.Index(rest[headerValueStart:], "-----")
		if headerClose < 0 {
			out.WriteString(rest)
			return out.String(), false
		}
		headerEnd := headerValueStart + headerClose + len("-----")
		header := rest[beginStart:headerEnd]
		if !strings.HasSuffix(header, "PRIVATE KEY-----") {
			out.WriteString(rest[:headerEnd])
			rest = rest[headerEnd:]
			continue
		}

		out.WriteString(rest[:headerEnd])
		endOffset := strings.Index(rest[headerEnd:], "-----END ")
		if endOffset < 0 {
			out.WriteString("\n[REDACTED]")
			return out.String(), true
		}
		endStart := headerEnd + endOffset
		endValueStart := endStart + len("-----END ")
		endClose := strings.Index(rest[endValueStart:], "-----")
		if endClose < 0 {
			out.WriteString("\n[REDACTED]")
			return out.String(), true
		}
		endEnd := endValueStart + endClose + len("-----")

		out.WriteString("\n[REDACTED]\n")
		out.WriteString(rest[endStart:endEnd])
		rest = rest[endEnd:]
	}
}

func isSensitiveQueryName(name string) bool {
	return isSensitiveName(name)
}
