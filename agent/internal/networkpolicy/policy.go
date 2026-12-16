package networkpolicy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Context string

const (
	ContextCorporate Context = "corporate"
	ContextVPN       Context = "vpn"
	ContextExternal  Context = "external"
)

const (
	DefaultCorporateInterval      = 30 * time.Second
	DefaultCorporateHighInterval  = 10 * time.Second
	DefaultVPNInterval            = 60 * time.Second
	DefaultVPNHighInterval        = 15 * time.Second
	DefaultExternalInterval       = 5 * time.Minute
	DefaultExternalRetryMin       = 5 * time.Minute
	DefaultExternalRetryMax       = 30 * time.Minute
	DefaultConnectedRetryMin      = 5 * time.Second
	DefaultConnectedRetryMax      = time.Minute
	DefaultContextRefreshInterval = 10 * time.Second
)

type Config struct {
	CorporateCIDRs    []netip.Prefix
	VPNCIDRs          []netip.Prefix
	CorporateInterval time.Duration
	CorporateHigh     time.Duration
	VPNInterval       time.Duration
	VPNHigh           time.Duration
	ExternalInterval  time.Duration
	ExternalRetryMin  time.Duration
	ExternalRetryMax  time.Duration
	ConnectedRetryMin time.Duration
	ConnectedRetryMax time.Duration
	RefreshInterval   time.Duration
}

func DefaultConfig() (Config, error) {
	var cfg Config
	var err error
	if cfg.CorporateCIDRs, err = ParseCIDRs("172.16.50.0/24,172.16.10.0/24,192.168.9.0/24"); err != nil {
		return Config{}, err
	}
	if cfg.VPNCIDRs, err = ParseCIDRs("10.1.1.0/24"); err != nil {
		return Config{}, err
	}
	cfg.CorporateInterval = DefaultCorporateInterval
	cfg.CorporateHigh = DefaultCorporateHighInterval
	cfg.VPNInterval = DefaultVPNInterval
	cfg.VPNHigh = DefaultVPNHighInterval
	cfg.ExternalInterval = DefaultExternalInterval
	cfg.ExternalRetryMin = DefaultExternalRetryMin
	cfg.ExternalRetryMax = DefaultExternalRetryMax
	cfg.ConnectedRetryMin = DefaultConnectedRetryMin
	cfg.ConnectedRetryMax = DefaultConnectedRetryMax
	cfg.RefreshInterval = DefaultContextRefreshInterval
	return cfg, nil
}

func ParseCIDRs(value string) ([]netip.Prefix, error) {
	var result []netip.Prefix
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("invalid IPv4 CIDR %q", item)
		}
		result = append(result, prefix.Masked())
	}
	return result, nil
}

type Detector struct {
	config  Config
	current atomic.Value
	wake    chan struct{}
	mu      sync.Mutex
	addrs   func() ([]netip.Addr, error)
	now     func() time.Time
}

func NewDetector(cfg Config) *Detector {
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = DefaultContextRefreshInterval
	}
	d := &Detector{
		config: cfg,
		wake:   make(chan struct{}, 1),
		addrs:  interfaceAddresses,
		now:    time.Now,
	}
	d.current.Store(ContextExternal)
	_, _ = d.refresh()
	return d
}

func (d *Detector) Context() Context {
	value, _ := d.current.Load().(Context)
	if value == "" {
		return ContextExternal
	}
	return value
}

func (d *Detector) Wake() <-chan struct{} { return d.wake }

// Notify wakes the event sender immediately, for example when an interactive
// browser navigation produces a high-priority browser audit event.
func (d *Detector) Notify() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *Detector) Run(ctx context.Context) {
	interval := d.config.RefreshInterval
	if interval <= 0 {
		interval = DefaultContextRefreshInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = d.refresh()
		}
	}
}

func (d *Detector) refresh() (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	addrs, err := d.addrs()
	if err != nil {
		return false, err
	}
	next := Classify(addrs, d.config.CorporateCIDRs, d.config.VPNCIDRs)
	previous := d.Context()
	if next == previous {
		return false, nil
	}
	d.current.Store(next)
	select {
	case d.wake <- struct{}{}:
	default:
	}
	return true, nil
}

func Classify(addrs []netip.Addr, corporate, vpn []netip.Prefix) Context {
	hasCorporate := false
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !addr.Is4() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
			continue
		}
		for _, prefix := range vpn {
			if prefix.Contains(addr) {
				return ContextVPN
			}
		}
		for _, prefix := range corporate {
			if prefix.Contains(addr) {
				hasCorporate = true
			}
		}
	}
	if hasCorporate {
		return ContextCorporate
	}
	return ContextExternal
}

// Intervals returns the upload interval after a successful batch and the
// retry bounds after transport failures. External/unreachable hosts use long
// retry bounds; all local collection continues regardless of these values.
func (d *Detector) Intervals(highPriority bool) (upload, retryMin, retryMax time.Duration) {
	cfg := d.config
	switch d.Context() {
	case ContextCorporate:
		upload = cfg.CorporateInterval
		if highPriority {
			upload = cfg.CorporateHigh
		}
		return upload, cfg.ConnectedRetryMin, cfg.ConnectedRetryMax
	case ContextVPN:
		upload = cfg.VPNInterval
		if highPriority {
			upload = cfg.VPNHigh
		}
		return upload, cfg.ConnectedRetryMin, cfg.ConnectedRetryMax
	default:
		return cfg.ExternalInterval, cfg.ExternalRetryMin, cfg.ExternalRetryMax
	}
}

func (d *Detector) CollectionInterval(base time.Duration) time.Duration {
	if base <= 0 {
		base = time.Minute
	}
	switch d.Context() {
	case ContextCorporate:
		if base > d.config.CorporateInterval {
			return d.config.CorporateInterval
		}
	case ContextVPN:
		if base > d.config.VPNInterval {
			return d.config.VPNInterval
		}
	}
	return base
}

func interfaceAddresses() ([]netip.Addr, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var result []netip.Addr
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, value := range addrs {
			var ip net.IP
			switch typed := value.(type) {
			case *net.IPNet:
				ip = typed.IP
			case *net.IPAddr:
				ip = typed.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				result = append(result, addr.Unmap())
			}
		}
	}
	return result, nil
}
