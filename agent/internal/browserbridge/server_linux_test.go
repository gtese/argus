//go:build linux

package browserbridge

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gtese/argus/agent/internal/spool"
	v1 "github.com/gtese/argus/contracts/v1"
)

type captureEnqueuer struct {
	mu     sync.Mutex
	events []v1.Event
}

func (c *captureEnqueuer) Enqueue(_ spool.Priority, events []v1.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, events...)
	return nil
}

func (c *captureEnqueuer) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

func TestBridgeAcceptsLocalNavigationAndRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "browser.sock")
	sink := &captureEnqueuer{}
	woken := make(chan struct{}, 1)
	server, err := Start(t.Context(), Options{
		SocketPath: path, Spool: sink, DeviceID: "device-1",
		Hostname: "host-1", IP: "192.168.9.20", Wake: func() {
			select {
			case woken <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"version":1,"type":"navigation","url":"https://example.com/a?token=secret&x=1","title":"Example","browser":"firefox","tab_id":3,"window_id":1,"transition":"link","source":"webNavigation"}` + "\n"
	if _, err := connection.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err := json.NewDecoder(bufio.NewReader(connection)).Decode(&reply); err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if reply["ok"] != true {
		t.Fatalf("reply = %#v", reply)
	}
	if sink.count() != 1 {
		t.Fatalf("enqueued %d events", sink.count())
	}
	event := sink.events[0]
	if event.Actor == nil || event.Actor.UID != uint32(os.Getuid()) {
		t.Fatalf("peer UID was not used: %+v", event.Actor)
	}
	if event.Attributes["url"] != "https://example.com/a?token=%5BREDACTED%5D&x=1" {
		t.Fatalf("url = %q", event.Attributes["url"])
	}
	select {
	case <-woken:
	default:
		t.Fatal("bridge did not wake event sender")
	}

	connection, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = connection.Write([]byte(`{"version":1,"type":"navigation","url":"https://example.com","browser":"firefox","uid":0}` + "\n"))
	reply = nil
	if err := json.NewDecoder(bufio.NewReader(connection)).Decode(&reply); err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if reply["ok"] != false || reply["error"] != "invalid_json" {
		t.Fatalf("unknown field reply = %#v", reply)
	}
}

func TestBridgeBoundsMessageSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "browser.sock")
	server, err := Start(t.Context(), Options{
		SocketPath: path, Spool: &captureEnqueuer{}, DeviceID: "device-1",
		Hostname: "host-1", IP: "192.168.9.20", MaxMessageBytes: 512,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = connection.Write([]byte(string(make([]byte, 0)) + string(repeatByte('x', 700))))
	_ = connection.Close()
	time.Sleep(20 * time.Millisecond)
}

func repeatByte(value byte, count int) []byte {
	result := make([]byte, count)
	for index := range result {
		result[index] = value
	}
	return result
}
