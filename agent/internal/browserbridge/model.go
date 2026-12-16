package browserbridge

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gtese/argus/agent/internal/identity"
	v1 "github.com/gtese/argus/contracts/v1"
)

const (
	ProtocolVersion = 1
	MaxMessageBytes = 64 << 10
	MaxURLBytes     = 8192
	MaxTitleBytes   = 512
)

var (
	browserPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	transitionPattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	usernamePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
)

type Message struct {
	Version    int    `json:"version"`
	Type       string `json:"type"`
	URL        string `json:"url"`
	Title      string `json:"title,omitempty"`
	Browser    string `json:"browser"`
	TabID      int64  `json:"tab_id,omitempty"`
	WindowID   int64  `json:"window_id,omitempty"`
	Transition string `json:"transition,omitempty"`
	Source     string `json:"source,omitempty"`
	Username   string `json:"username_hint,omitempty"`
}

type EventOptions struct {
	DeviceID   string
	Hostname   string
	IP         string
	Now        func() time.Time
	ClockTrust v1.ClockTrust
	Accounts   identity.Lookup
}

func (m Message) Validate() error {
	if m.Version != ProtocolVersion {
		return errors.New("unsupported browser bridge protocol version")
	}
	if m.Type != "navigation" {
		return errors.New("unsupported browser bridge message type")
	}
	browser := strings.ToLower(strings.TrimSpace(m.Browser))
	if !browserPattern.MatchString(browser) {
		return errors.New("browser name is invalid")
	}
	if len(m.URL) == 0 || len(m.URL) > MaxURLBytes {
		return errors.New("browser URL is missing or too long")
	}
	if len(m.Title) > MaxTitleBytes {
		return errors.New("browser title is too long")
	}
	if m.Transition != "" && !transitionPattern.MatchString(strings.ToLower(m.Transition)) {
		return errors.New("transition is invalid")
	}
	if m.Source != "" && !transitionPattern.MatchString(strings.ToLower(m.Source)) {
		return errors.New("source is invalid")
	}
	if m.Username != "" && !usernamePattern.MatchString(m.Username) {
		return errors.New("username hint is invalid")
	}
	return nil
}

func SanitizeURL(raw string) (sanitized string, host string, err error) {
	if len(raw) == 0 || len(raw) > MaxURLBytes || strings.ContainsAny(raw, "\r\n\x00") {
		return "", "", errors.New("URL is missing, contains control characters, or is too long")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", "", errors.New("URL is not valid")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", errors.New("only HTTP and HTTPS URLs are recorded")
	}
	hostname := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if hostname == "" {
		return "", "", errors.New("URL host is missing")
	}
	port := parsed.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	parsed.Host = hostname
	if port != "" {
		parsed.Host = hostname + ":" + port
	}
	parsed.Scheme = scheme
	parsed.User = nil
	parsed.Fragment = ""
	parsed.RawFragment = ""
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	values, parseErr := url.ParseQuery(parsed.RawQuery)
	if parseErr == nil && parsed.RawQuery != "" {
		for key := range values {
			if sensitiveQueryName(key) {
				values.Set(key, "[REDACTED]")
			}
		}
		parsed.RawQuery = values.Encode()
	} else if sensitiveRawQuery(parsed.RawQuery) {
		parsed.RawQuery = redactRawQuery(parsed.RawQuery)
	}
	result := parsed.String()
	if len(result) > MaxURLBytes {
		return "", "", errors.New("sanitized URL is too long")
	}
	return result, hostname, nil
}

func sensitiveQueryName(name string) bool {
	lower := strings.ToLower(name)
	for _, marker := range []string{
		"token", "secret", "password", "passwd", "passphrase", "apikey",
		"api_key", "access_key", "private_key", "credential", "authorization",
		"session", "signature", "auth", "cookie",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return lower == "key" || lower == "sig" || lower == "code"
}

func sensitiveRawQuery(raw string) bool {
	for _, item := range strings.Split(raw, "&") {
		name, _, _ := strings.Cut(item, "=")
		decoded, err := url.QueryUnescape(name)
		if err == nil && sensitiveQueryName(decoded) {
			return true
		}
	}
	return false
}

func redactRawQuery(raw string) string {
	parts := strings.Split(raw, "&")
	for index, item := range parts {
		name, _, found := strings.Cut(item, "=")
		decoded, err := url.QueryUnescape(name)
		if found && err == nil && sensitiveQueryName(decoded) {
			parts[index] = name + "=[REDACTED]"
		}
	}
	return strings.Join(parts, "&")
}

func BuildEvent(message Message, peerUID uint32, options EventOptions) (v1.Event, error) {
	if err := message.Validate(); err != nil {
		return v1.Event{}, err
	}
	sanitized, host, err := SanitizeURL(message.URL)
	if err != nil {
		return v1.Event{}, err
	}
	if options.DeviceID == "" || options.Hostname == "" || options.IP == "" {
		return v1.Event{}, errors.New("browser event host metadata is incomplete")
	}
	nowFn := options.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	trust := options.ClockTrust
	if trust == "" {
		trust = v1.ClockTrustUnreliable
	}
	eventID, err := randomUUID()
	if err != nil {
		return v1.Event{}, err
	}
	attributes := map[string]string{
		"browser":        strings.ToLower(strings.TrimSpace(message.Browser)),
		"url":            sanitized,
		"domain":         host,
		"url_visibility": string(v1.VisibilityKnown),
		"url_source":     "browser_extension",
		"peer_uid":       fmt.Sprintf("%d", peerUID),
		"tab_id":         fmt.Sprintf("%d", message.TabID),
		"window_id":      fmt.Sprintf("%d", message.WindowID),
	}
	if transition := strings.ToLower(strings.TrimSpace(message.Transition)); transition != "" {
		attributes["transition"] = transition
	}
	if source := strings.ToLower(strings.TrimSpace(message.Source)); source != "" {
		attributes["source"] = source
	}
	if title := strings.TrimSpace(message.Title); title != "" {
		attributes["page_title"] = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, title)
	}
	username := fmt.Sprintf("uid:%d", peerUID)
	accountSource := identity.SourceUnknown
	if options.Accounts != nil {
		account := options.Accounts.ResolveUID(peerUID)
		if account.Username != "" {
			username = account.Username
		}
		if account.Source != "" {
			accountSource = account.Source
		}
	} else if hint := strings.TrimSpace(message.Username); usernamePattern.MatchString(hint) {
		// Preserve the historical hint path for embedders that have no account
		// resolver. The production server always supplies a resolver so the
		// kernel-observed peer UID is authoritative.
		username = hint
		attributes["username_hint"] = hint
	}
	event := v1.Event{
		ID:            eventID,
		SchemaVersion: v1.SchemaVersion,
		DeviceID:      options.DeviceID,
		Sequence:      1,
		CollectedAt:   nowFn().UTC(),
		ClockTrust:    trust,
		Kind:          v1.EventKindBrowserNavigate,
		Host:          v1.Host{Hostname: options.Hostname, IP: options.IP},
		Actor: &v1.Actor{
			UID: peerUID, EUID: peerUID, Username: username, AccountSource: accountSource,
		},
		Attributes: attributes,
	}
	if err := event.Validate(); err != nil {
		return v1.Event{}, err
	}
	return event, nil
}

func randomUUID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate browser event ID: %w", err)
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" +
		encoded[16:20] + "-" + encoded[20:32], nil
}
