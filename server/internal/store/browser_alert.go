package store

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	maxAlertURLBytes         = 8192
	browserCorrelationWindow = 5 * 60
)

type browserNavigation struct {
	URL            string
	Domain         string
	Port           int
	Browser        string
	URLSource      string
	URLVisibility  string
	TabID          string
	WindowID       string
	Title          string
	NavigationType string
}

func browserMatchesAlertProcess(alert Alert, navigation browserNavigation, event v1.Event) bool {
	browserProgram := navigation.Browser
	if event.Process != nil {
		browserProgram = programName(event.Process.Executable)
	}
	alertProgram := alert.ProgramName
	if alertProgram == "" {
		alertProgram = programName(alert.Process)
	}
	if browserProgram == "" || alertProgram == "" {
		return true
	}
	return strings.EqualFold(browserProgram, alertProgram)
}

// ParseBrowserNavigation validates and sanitizes browser navigation metadata.
// It accepts only top-level HTTP(S) navigation; in-browser schemes, file URLs,
// credentials in userinfo and fragments are never persisted.
func ParseBrowserNavigation(event v1.Event) (browserNavigation, bool) {
	if event.Kind != v1.EventKindBrowserNavigate || event.Attributes == nil {
		return browserNavigation{}, false
	}
	raw := strings.TrimSpace(event.Attributes["url"])
	if raw == "" {
		return browserNavigation{}, false
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return browserNavigation{}, false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return browserNavigation{}, false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" || strings.ContainsAny(host, "\r\n\x00") {
		return browserNavigation{}, false
	}

	port := 0
	explicitPort := parsed.Port()
	if explicitPort != "" {
		parsedPort, parseErr := strconv.Atoi(explicitPort)
		if parseErr != nil || parsedPort < 1 || parsedPort > 65535 {
			return browserNavigation{}, false
		}
		port = parsedPort
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}

	parsed.Scheme = scheme
	parsed.User = nil
	parsed.Fragment = ""
	parsed.RawFragment = ""
	parsed.Host = host
	if explicitPort != "" && !isDefaultPort(scheme, port) {
		parsed.Host = host + ":" + strconv.Itoa(port)
	}
	query := parsed.Query()
	for name := range query {
		if sensitiveQueryName(name) {
			query.Set(name, "[REDACTED]")
		}
	}
	parsed.RawQuery = query.Encode()
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	sanitized := parsed.String()
	if len(sanitized) > maxAlertURLBytes {
		sanitized = sanitized[:maxAlertURLBytes] + "[truncated]"
	}

	browser := safeLabel(event.Attributes["browser"], 64)
	if browser == "" && event.Process != nil {
		browser = programName(event.Process.Executable)
	}
	source := safeLabel(event.Attributes["source"], 64)
	if source == "" {
		source = "browser_extension"
	}
	return browserNavigation{
		URL:            sanitized,
		Domain:         host,
		Port:           port,
		Browser:        browser,
		URLSource:      source,
		URLVisibility:  string(v1.VisibilityObserved),
		TabID:          safeLabel(event.Attributes["tab_id"], 64),
		WindowID:       safeLabel(event.Attributes["window_id"], 64),
		Title:          safeLabel(event.Attributes["title"], 256),
		NavigationType: safeLabel(event.Attributes["transition"], 64),
	}, true
}

func sensitiveQueryName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, marker := range []string{
		"token", "password", "passwd", "passphrase", "secret", "apikey", "api_key",
		"access_key", "private_key", "credential", "authorization", "session", "cookie",
		"signature", "jwt",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return lower == "key" || lower == "auth" || lower == "sig" || lower == "code"
}

func isDefaultPort(scheme string, port int) bool {
	return (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
}

func programName(executable string) string {
	executable = strings.TrimSpace(executable)
	if executable == "" {
		return ""
	}
	name := strings.TrimSpace(filepath.Base(executable))
	if name == "." || name == "/" {
		return ""
	}
	return safeLabel(name, 128)
}

func safeLabel(value string, limit int) string {
	value = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value))
	if runes := []rune(value); len(runes) > limit {
		value = string(runes[:limit])
	}
	return value
}

func alertDestinationDisplay(ip, domain string, port int) string {
	host := strings.TrimSpace(domain)
	if host == "" {
		host = strings.TrimSpace(ip)
	} else if ip != "" && ip != domain {
		host += " (" + ip + ")"
	}
	if host == "" {
		return ""
	}
	if port > 0 {
		return fmt.Sprintf("%s:%d", host, port)
	}
	return host
}

func populateNetworkAlertDetails(alert *Alert, event v1.Event) {
	if alert.Evidence == nil {
		alert.Evidence = make(map[string]any)
	}
	if event.Process != nil {
		alert.ProgramName = programName(event.Process.Executable)
		alert.PID = event.Process.PID
	}
	if event.Flow != nil {
		alert.DestinationPort = int(event.Flow.DestinationPort)
		if event.Flow.URL != "" {
			navigation, ok := ParseBrowserNavigation(v1.Event{
				Kind: v1.EventKindBrowserNavigate, Process: event.Process,
				Attributes: map[string]string{"url": event.Flow.URL, "source": "network_observation"},
			})
			if ok {
				alert.URL = navigation.URL
				alert.URLVisibility = navigation.URLVisibility
				alert.URLSource = "network_observation"
			}
		}
	}
	storeAlertDetails(alert)
}

func storeAlertDetails(alert *Alert) {
	if alert.Evidence == nil {
		alert.Evidence = make(map[string]any)
	}
	if alert.DestinationPort > 0 {
		alert.Evidence["destination_port"] = alert.DestinationPort
	}
	if alert.ProgramName != "" {
		alert.Evidence["program_name"] = alert.ProgramName
	}
	if alert.URL != "" {
		alert.Evidence["url"] = alert.URL
		alert.Evidence["url_visibility"] = alert.URLVisibility
		alert.Evidence["url_source"] = alert.URLSource
	}
	if alert.Browser != "" {
		alert.Evidence["browser"] = alert.Browser
	}
	if alert.PID > 0 {
		alert.Evidence["pid"] = alert.PID
	}
	if alert.TabID != "" {
		alert.Evidence["tab_id"] = alert.TabID
	}
	if alert.WindowID != "" {
		alert.Evidence["window_id"] = alert.WindowID
	}
	if alert.PageTitle != "" {
		alert.Evidence["page_title"] = alert.PageTitle
	}
}

func hydrateAlertDetails(alert *Alert) {
	if alert.Evidence == nil {
		return
	}
	if alert.ProgramName == "" {
		alert.ProgramName = evidenceString(alert.Evidence, "program_name")
	}
	if alert.ProgramName == "" && alert.Process != "" {
		alert.ProgramName = programName(alert.Process)
	}
	if alert.DestinationPort == 0 {
		alert.DestinationPort = evidenceInt(alert.Evidence, "destination_port")
	}
	if alert.URL == "" {
		alert.URL = evidenceString(alert.Evidence, "url")
		alert.URLVisibility = evidenceString(alert.Evidence, "url_visibility")
		alert.URLSource = evidenceString(alert.Evidence, "url_source")
	}
	if alert.Browser == "" {
		alert.Browser = evidenceString(alert.Evidence, "browser")
	}
	if alert.PID == 0 {
		alert.PID = evidenceInt(alert.Evidence, "pid")
	}
	if alert.TabID == "" {
		alert.TabID = evidenceString(alert.Evidence, "tab_id")
	}
	if alert.WindowID == "" {
		alert.WindowID = evidenceString(alert.Evidence, "window_id")
	}
	if alert.PageTitle == "" {
		alert.PageTitle = evidenceString(alert.Evidence, "page_title")
	}
}

func evidenceString(evidence map[string]any, key string) string {
	value, _ := evidence[key].(string)
	return safeLabel(value, maxAlertURLBytes)
}

func evidenceInt(evidence map[string]any, key string) int {
	switch value := evidence[key].(type) {
	case float64:
		return int(value)
	case int:
		return value
	case int64:
		return int(value)
	case string:
		parsed, _ := strconv.Atoi(value)
		return parsed
	default:
		return 0
	}
}

func mergeAlertEvidence(existing, additions map[string]any) map[string]any {
	if existing == nil {
		existing = make(map[string]any)
	}
	for key, value := range additions {
		existing[key] = value
	}
	return existing
}
