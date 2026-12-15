package v1

import (
	"net/url"
	"strings"
)

var secretFlags = map[string]struct{}{
	"--password": {}, "--passwd": {}, "--token": {}, "--api-key": {},
	"--secret": {}, "--authorization": {}, "--private-key": {},
	"-p": {},
}

func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	redactNext := false
	inPEM := false
	for i, arg := range args {
		if inPEM {
			if strings.Contains(arg, "-----END ") {
				inPEM = false
			}
			out[i] = "[REDACTED]"
			continue
		}
		if strings.Contains(arg, "-----BEGIN ") && strings.Contains(arg, "PRIVATE KEY-----") {
			out[i], inPEM = redactPEMArgument(arg)
			continue
		}
		if redactNext {
			out[i] = "[REDACTED]"
			redactNext = false
			continue
		}
		key, _, hasValue := strings.Cut(arg, "=")
		if hasValue {
			if _, secret := secretFlags[key]; secret {
				out[i] = key + "=[REDACTED]"
				continue
			}
		}
		if _, secret := secretFlags[arg]; secret {
			out[i] = arg
			redactNext = true
			continue
		}
		if parsed, err := url.Parse(arg); err == nil && parsed.IsAbs() && parsed.RawQuery != "" {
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
		out[i] = arg
	}
	return out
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
	lower := strings.ToLower(name)
	for _, marker := range []string{
		"token", "key", "secret", "password", "passwd", "passphrase",
		"authorization", "credential",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
