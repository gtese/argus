package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/gtese/argus/agent/internal/browserbridge"
)

func main() {
	socket := strings.TrimSpace(os.Getenv("ARGUS_BROWSER_SOCKET"))
	if socket == "" {
		socket = browserbridge.DefaultSocketPath
	}
	reader := bufio.NewReader(os.Stdin)
	writer := bufio.NewWriter(os.Stdout)
	for {
		message, err := readNativeMessage(reader)
		if errors.Is(err, io.EOF) {
			return
		}
		reply := map[string]any{"ok": false, "error": "invalid_message"}
		if err == nil {
			reply = forwardMessage(socket, message)
		}
		if writeErr := writeNativeMessage(writer, reply); writeErr != nil {
			return
		}
	}
}

func readNativeMessage(reader io.Reader) (browserbridge.Message, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return browserbridge.Message{}, err
	}
	length := binary.NativeEndian.Uint32(header[:])
	if length == 0 || length > browserbridge.MaxMessageBytes {
		return browserbridge.Message{}, errors.New("native message size is invalid")
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(reader, payload); err != nil {
		return browserbridge.Message{}, err
	}
	var native nativeNavigationMessage
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&native); err != nil {
		return browserbridge.Message{}, err
	}
	message := browserbridge.Message{
		Version: native.Version, Type: native.Type, URL: native.URL,
		Title: native.Title, Browser: native.Browser,
		TabID: native.TabID, WindowID: native.WindowID,
		Transition: native.TransitionType, Source: native.URLSource,
		Username: native.UsernameHint,
	}
	if native.Kind != "" && native.Kind != "browser.navigation" {
		return browserbridge.Message{}, errors.New("unsupported browser navigation kind")
	}
	if native.Protocol != "" && native.Protocol != "http" && native.Protocol != "https" {
		return browserbridge.Message{}, errors.New("unsupported browser URL protocol")
	}
	if native.FrameID != 0 {
		return browserbridge.Message{}, errors.New("browser bridge only accepts top-level frames")
	}
	if message.Username == "" {
		message.Username = os.Getenv("USER")
	}
	if err := message.Validate(); err != nil {
		return browserbridge.Message{}, err
	}
	sanitized, _, err := browserbridge.SanitizeURL(message.URL)
	if err != nil {
		return browserbridge.Message{}, err
	}
	message.URL = sanitized
	return message, nil
}

// nativeNavigationMessage mirrors the cross-browser WebExtensions core.
// Mapping it explicitly keeps the extension contract small and prevents
// arbitrary extension fields from crossing the native boundary.
type nativeNavigationMessage struct {
	Version        int    `json:"version"`
	Type           string `json:"type"`
	Kind           string `json:"kind,omitempty"`
	Browser        string `json:"browser"`
	URL            string `json:"url"`
	Host           string `json:"host,omitempty"`
	Port           int    `json:"port,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
	URLVisibility  string `json:"urlVisibility,omitempty"`
	URLSource      string `json:"urlSource,omitempty"`
	Title          string `json:"title,omitempty"`
	TabID          int64  `json:"tabId,omitempty"`
	WindowID       int64  `json:"windowId,omitempty"`
	FrameID        int64  `json:"frameId,omitempty"`
	NavigationType string `json:"navigationType,omitempty"`
	TransitionType string `json:"transitionType,omitempty"`
	ObservedAt     string `json:"observedAt,omitempty"`
	UsernameHint   string `json:"username_hint,omitempty"`
}

func writeNativeMessage(writer interface {
	io.Writer
	Flush() error
}, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(payload) > browserbridge.MaxMessageBytes {
		return errors.New("native response is too large")
	}
	var header [4]byte
	binary.NativeEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := writer.Write(header[:]); err != nil {
		return err
	}
	if _, err := writer.Write(payload); err != nil {
		return err
	}
	return writer.Flush()
}

func forwardMessage(socket string, message browserbridge.Message) map[string]any {
	connection, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return map[string]any{"ok": false, "error": "agent_unavailable"}
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	if err := json.NewEncoder(connection).Encode(message); err != nil {
		return map[string]any{"ok": false, "error": "agent_unavailable"}
	}
	var reply map[string]any
	if err := json.NewDecoder(bufio.NewReader(connection)).Decode(&reply); err != nil {
		return map[string]any{"ok": false, "error": "agent_unavailable"}
	}
	return reply
}
