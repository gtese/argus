package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/browserbridge"
)

func frame(t *testing.T, value any) []byte {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var header [4]byte
	binary.NativeEndian.PutUint32(header[:], uint32(len(payload)))
	return append(header[:], payload...)
}

func TestNativeMessageFramingAndForwarding(t *testing.T) {
	input := frame(t, map[string]any{
		"version": 1, "type": "navigation", "kind": "browser.navigation",
		"url": "https://example.com/path?token=secret", "host": "example.com",
		"port": 443, "protocol": "https", "urlVisibility": "observed",
		"urlSource": "browser_extension", "browser": "firefox", "tabId": 3,
		"windowId": 2, "frameId": 0, "navigationType": "committed",
		"transitionType": "link", "observedAt": "2026-12-16T02:00:00Z",
	})
	reader := bufio.NewReader(bytes.NewReader(input))
	message, err := readNativeMessage(reader)
	if err != nil {
		t.Fatal(err)
	}
	if message.URL != "https://example.com/path?token=%5BREDACTED%5D" {
		t.Fatalf("URL was not sanitized before forwarding: %q", message.URL)
	}

	tempDir, err := os.MkdirTemp("/tmp", "argus-host-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })
	socket := filepath.Join(tempDir, "browser.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan browserbridge.Message, 1)
	go func() {
		connection, acceptErr := listener.AcceptUnix()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		var forwarded browserbridge.Message
		_ = json.NewDecoder(connection).Decode(&forwarded)
		received <- forwarded
		_, _ = io.WriteString(connection, `{"ok":true}`+"\n")
	}()
	reply := forwardMessage(socket, message)
	if reply["ok"] != true {
		t.Fatalf("reply = %#v", reply)
	}
	select {
	case got := <-received:
		if got.URL != message.URL {
			t.Fatalf("forwarded URL = %q", got.URL)
		}
	case <-time.After(time.Second):
		t.Fatal("native host did not forward message")
	}
}

func TestNativeHostUnavailableAgentReturnsGenericError(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "missing.sock")
	reply := forwardMessage(socket, browserbridge.Message{
		Version: 1, Type: "navigation", URL: "https://example.com/", Browser: "firefox",
	})
	if reply["ok"] != false || reply["error"] != "agent_unavailable" {
		t.Fatalf("reply = %#v", reply)
	}
}
