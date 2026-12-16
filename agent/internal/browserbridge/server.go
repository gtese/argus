package browserbridge

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gtese/argus/agent/internal/identity"
	"github.com/gtese/argus/agent/internal/spool"
	v1 "github.com/gtese/argus/contracts/v1"
)

const DefaultSocketPath = "/run/argus-agent/browser.sock"

type Enqueuer interface {
	Enqueue(priority spool.Priority, events []v1.Event) error
}

type Options struct {
	SocketPath      string
	Spool           Enqueuer
	DeviceID        string
	Hostname        string
	IP              string
	ClockTrust      v1.ClockTrust
	Now             func() time.Time
	Wake            func()
	MessagesPerSec  int
	Burst           int
	MaxMessageBytes int
	Accounts        identity.Lookup
}

type Server struct {
	options Options
	path    string
	ln      *net.UnixListener
	limit   *rateLimiter
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func Start(ctx context.Context, options Options) (*Server, error) {
	if options.SocketPath == "" {
		options.SocketPath = DefaultSocketPath
	}
	if options.Spool == nil {
		return nil, errors.New("browser bridge requires a spool enqueuer")
	}
	if options.DeviceID == "" || options.Hostname == "" || options.IP == "" {
		return nil, errors.New("browser bridge host metadata is incomplete")
	}
	if options.MessagesPerSec <= 0 {
		options.MessagesPerSec = 20
	}
	if options.Burst <= 0 {
		options.Burst = 40
	}
	if options.MaxMessageBytes <= 0 {
		options.MaxMessageBytes = MaxMessageBytes
	}
	if options.MaxMessageBytes > MaxMessageBytes {
		return nil, errors.New("browser bridge message limit exceeds hard maximum")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	parent := filepath.Dir(options.SocketPath)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, fmt.Errorf("create browser socket directory: %w", err)
	}
	if err := os.Chmod(parent, 0o755); err != nil {
		return nil, fmt.Errorf("protect browser socket directory: %w", err)
	}
	if info, err := os.Lstat(options.SocketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 || info.IsDir() {
			return nil, fmt.Errorf("browser socket path exists and is not a socket: %s", options.SocketPath)
		}
		if err := os.Remove(options.SocketPath); err != nil {
			return nil, fmt.Errorf("remove stale browser socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	address := &net.UnixAddr{Name: options.SocketPath, Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		return nil, fmt.Errorf("listen browser socket: %w", err)
	}
	listener.SetUnlinkOnClose(true)
	if err := os.Chmod(options.SocketPath, 0o666); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("set browser socket permissions: %w", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	server := &Server{
		options: options,
		path:    options.SocketPath,
		ln:      listener,
		limit:   newRateLimiter(options.MessagesPerSec, options.Burst, options.Now),
		cancel:  cancel,
	}
	server.wg.Add(1)
	go func() {
		defer server.wg.Done()
		<-runCtx.Done()
		_ = listener.Close()
	}()
	server.wg.Add(1)
	go server.acceptLoop()
	return server, nil
}

func (s *Server) Path() string { return s.path }

func (s *Server) Close() error {
	s.cancel()
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		connection, err := s.ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(connection)
		}()
	}
}

func (s *Server) handle(connection *net.UnixConn) {
	defer connection.Close()
	uid, gid, err := peerCredentials(connection)
	if err != nil {
		return
	}
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(io.LimitReader(connection, int64(s.options.MaxMessageBytes)+1))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return
	}
	if len(line) == 0 || len(line) > s.options.MaxMessageBytes {
		writeReply(connection, map[string]any{"ok": false, "error": "invalid_message"})
		return
	}
	if !s.limit.Allow(uid) {
		writeReply(connection, map[string]any{"ok": false, "error": "rate_limited"})
		return
	}
	decoder := json.NewDecoder(bytesReader(line))
	decoder.DisallowUnknownFields()
	var message Message
	if err := decoder.Decode(&message); err != nil {
		writeReply(connection, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	event, err := BuildEvent(message, uid, EventOptions{
		DeviceID: s.options.DeviceID, Hostname: s.options.Hostname, IP: s.options.IP,
		Now: s.options.Now, ClockTrust: s.options.ClockTrust, Accounts: s.options.Accounts,
	})
	if err != nil {
		writeReply(connection, map[string]any{"ok": false, "error": "invalid_message"})
		return
	}
	event.Attributes["peer_gid"] = fmt.Sprintf("%d", gid)
	if err := s.options.Spool.Enqueue(spool.PriorityHigh, []v1.Event{event}); err != nil {
		writeReply(connection, map[string]any{"ok": false, "error": "spool_unavailable"})
		return
	}
	if s.options.Wake != nil {
		s.options.Wake()
	}
	writeReply(connection, map[string]any{"ok": true})
}

func writeReply(connection *net.UnixConn, value any) {
	_ = connection.SetWriteDeadline(time.Now().Add(time.Second))
	_ = json.NewEncoder(connection).Encode(value)
}

func bytesReader(data []byte) io.Reader {
	return &byteReader{data: data}
}

type byteReader struct {
	data []byte
	pos  int
}

func (r *byteReader) Read(target []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(target, r.data[r.pos:])
	r.pos += n
	return n, nil
}
