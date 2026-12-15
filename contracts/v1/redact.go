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
			out[i] = arg
			inPEM = true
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
				lower := strings.ToLower(name)
				if strings.Contains(lower, "token") || strings.Contains(lower, "key") || strings.Contains(lower, "secret") {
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
