package discovery

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gtese/argus/server/internal/store"
	"golang.org/x/crypto/ssh"
)

type Config struct {
	AllowedCIDRs []netip.Prefix
	Excluded     map[netip.Addr]struct{}
	PlatformIP   netip.Addr
	Ports        []int
	Concurrency  int
	RatePerSec   int
	Timeout      time.Duration
	MaxHosts     int
}

type Scanner struct {
	cfg    Config
	active atomic.Bool

	rateMu      sync.Mutex
	rateTokens  float64
	rateUpdated time.Time
}

func New(cfg Config) (*Scanner, error) {
	if len(cfg.AllowedCIDRs) == 0 {
		return nil, errors.New("at least one scan allowlist CIDR is required")
	}
	if len(cfg.Ports) == 0 {
		cfg.Ports = []int{22, 443, 8443}
	}
	if cfg.Concurrency <= 0 || cfg.Concurrency > 64 {
		cfg.Concurrency = 16
	}
	if cfg.RatePerSec <= 0 || cfg.RatePerSec > 500 {
		cfg.RatePerSec = 20
	}
	if cfg.Timeout <= 0 || cfg.Timeout > 10*time.Second {
		cfg.Timeout = 500 * time.Millisecond
	}
	if cfg.MaxHosts <= 0 || cfg.MaxHosts > 4096 {
		cfg.MaxHosts = 1024
	}
	for i := range cfg.AllowedCIDRs {
		cfg.AllowedCIDRs[i] = cfg.AllowedCIDRs[i].Masked()
	}
	return &Scanner{
		cfg: cfg, rateTokens: 1, rateUpdated: time.Now(),
	}, nil
}

func (s *Scanner) Config() Config { return s.cfg }

// TryAcquire admits at most one scan run at a time. Run releases the slot
// before returning, including on cancellation or validation failure.
func (s *Scanner) TryAcquire() bool { return s.active.CompareAndSwap(false, true) }

func (s *Scanner) Release() { s.release() }

func (s *Scanner) release() { s.active.Store(false) }

func (s *Scanner) AllowsAddress(address string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || !addr.Is4() {
		return false
	}
	if _, excluded := s.cfg.Excluded[addr]; excluded || addr == s.cfg.PlatformIP {
		return false
	}
	for _, prefix := range s.cfg.AllowedCIDRs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Scanner) ValidateScope(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
	if err != nil || !prefix.Addr().Is4() {
		return netip.Prefix{}, errors.New("scope must be an IPv4 CIDR")
	}
	prefix = prefix.Masked()
	if prefix.Bits() < 24 {
		return netip.Prefix{}, errors.New("scope must be /24 or narrower")
	}
	allowed := false
	for _, candidate := range s.cfg.AllowedCIDRs {
		if candidate.Bits() <= prefix.Bits() &&
			candidate.Contains(prefix.Addr()) &&
			candidate.Contains(lastAddress(prefix)) {
			allowed = true
			break
		}
	}
	if !allowed {
		return netip.Prefix{}, errors.New("scope is outside the registered allowlist")
	}
	count := 0
	for addr := prefix.Addr(); prefix.Contains(addr); addr = addr.Next() {
		count++
		if count > s.cfg.MaxHosts+2 {
			return netip.Prefix{}, errors.New("scope exceeds maximum host count")
		}
		if !addr.Next().IsValid() {
			break
		}
	}
	return prefix, nil
}

func (s *Scanner) addresses(prefix netip.Prefix) []netip.Addr {
	out := make([]netip.Addr, 0, 256)
	for addr := prefix.Addr(); prefix.Contains(addr); addr = addr.Next() {
		if addr == prefix.Addr() || addr == lastAddress(prefix) {
			if !addr.Next().IsValid() {
				break
			}
			continue
		}
		if _, skip := s.cfg.Excluded[addr]; skip {
			if !addr.Next().IsValid() {
				break
			}
			continue
		}
		out = append(out, addr)
		if len(out) >= s.cfg.MaxHosts || !addr.Next().IsValid() {
			break
		}
	}
	return out
}

func lastAddress(prefix netip.Prefix) netip.Addr {
	raw := prefix.Masked().Addr().As4()
	bits := prefix.Bits()
	value := uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
	if bits < 32 {
		value |= (uint32(1) << uint(32-bits)) - 1
	}
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}

func (s *Scanner) Run(ctx context.Context, repository store.OpsStore, run store.ScanRun) {
	defer s.release()
	now := time.Now().UTC()
	run.Status = "running"
	run.StartedAt = &now
	_ = repository.UpdateScanRun(ctx, run)
	prefix, err := s.ValidateScope(run.ScopeCIDR)
	if err != nil {
		s.finish(ctx, repository, run, "failed", err.Error())
		return
	}
	addresses := s.addresses(prefix)
	run.TotalHosts = len(addresses)
	_ = repository.UpdateScanRun(ctx, run)

	jobs := make(chan netip.Addr)
	results := make(chan store.ScanHost, s.cfg.Concurrency)
	var wg sync.WaitGroup
	var completed, up atomic.Int64
	for i := 0; i < s.cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for addr := range jobs {
				host := s.probeHost(ctx, run.ID, addr)
				results <- host
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, addr := range addresses {
			select {
			case <-ctx.Done():
				return
			case jobs <- addr:
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()
	for host := range results {
		_ = repository.AddScanHost(ctx, host)
		completed.Add(1)
		if host.Reachable {
			up.Add(1)
		}
		if int(completed.Load())%10 == 0 || int(completed.Load()) == len(addresses) {
			run.Completed = int(completed.Load())
			run.HostsUp = int(up.Load())
			_ = repository.UpdateScanRun(ctx, run)
		}
	}
	if err := ctx.Err(); err != nil {
		s.finish(ctx, repository, run, "cancelled", "scan cancelled")
		return
	}
	run.Completed = int(completed.Load())
	run.HostsUp = int(up.Load())
	s.finish(ctx, repository, run, "succeeded", "")
}

func (s *Scanner) finish(ctx context.Context, repository store.OpsStore, run store.ScanRun, status, message string) {
	end := time.Now().UTC()
	run.Status = status
	run.Error = message
	run.FinishedAt = &end
	_ = repository.UpdateScanRun(ctx, run)
}

func (s *Scanner) probeHost(ctx context.Context, runID string, addr netip.Addr) store.ScanHost {
	host := store.ScanHost{RunID: runID, Address: addr.String(), ObservedAt: time.Now().UTC()}
	for _, port := range s.cfg.Ports {
		if ctx.Err() != nil {
			break
		}
		if err := s.waitConnection(ctx); err != nil {
			break
		}
		conn, err := (&net.Dialer{Timeout: s.cfg.Timeout}).DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), fmt.Sprint(port)))
		if err != nil {
			continue
		}
		host.OpenPorts = append(host.OpenPorts, port)
		host.Reachable = true
		_ = conn.Close()
	}
	if containsPort(host.OpenPorts, 22) {
		host.SSHOpen = true
		host.SSHHostKeyAlgorithm, host.SSHHostKeyFingerprint, host.SSHHostKeyPublic =
			s.identifySSH(ctx, net.JoinHostPort(addr.String(), "22"), s.cfg.Timeout)
	}
	return host
}

func (s *Scanner) waitConnection(ctx context.Context) error {
	for {
		s.rateMu.Lock()
		now := time.Now()
		elapsed := now.Sub(s.rateUpdated).Seconds()
		s.rateUpdated = now
		s.rateTokens += elapsed * float64(s.cfg.RatePerSec)
		if s.rateTokens > 1 {
			s.rateTokens = 1
		}
		if s.rateTokens >= 1 {
			s.rateTokens--
			s.rateMu.Unlock()
			return nil
		}
		delay := time.Duration((1 - s.rateTokens) / float64(s.cfg.RatePerSec) * float64(time.Second))
		s.rateMu.Unlock()
		if delay < time.Millisecond {
			delay = time.Millisecond
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *Scanner) identifySSH(ctx context.Context, target string, timeout time.Duration) (alg, fingerprint, public string) {
	if err := s.waitConnection(ctx); err != nil {
		return "", "", ""
	}
	return identifySSH(ctx, target, timeout)
}

func identifySSH(ctx context.Context, target string, timeout time.Duration) (alg, fingerprint, public string) {
	dialer := net.Dialer{Timeout: timeout}
	raw, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return "", "", ""
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	cfg := &ssh.ClientConfig{
		User: "argus-discovery",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			alg = key.Type()
			fingerprint = ssh.FingerprintSHA256(key)
			public = base64.StdEncoding.EncodeToString(key.Marshal())
			return nil
		},
		Timeout: 2 * time.Second,
	}
	conn, _, _, _ := ssh.NewClientConn(raw, target, cfg)
	if conn != nil {
		_ = conn.Close()
	}
	return alg, fingerprint, public
}

func containsPort(ports []int, wanted int) bool {
	for _, port := range ports {
		if port == wanted {
			return true
		}
	}
	return false
}
