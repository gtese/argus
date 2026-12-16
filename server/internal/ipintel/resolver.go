package ipintel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gtese/argus/server/internal/store"
)

const (
	DefaultEndpoint         = "https://ipwho.is"
	DefaultTimeout          = 3 * time.Second
	DefaultWorkers          = 4
	DefaultMaxLookupsPerRun = 32
	maxResponseBytes        = 64 << 10
)

type Cache interface {
	ListIPIntelligence(context.Context, []string) ([]store.IPIntelligence, error)
	SaveIPIntelligence(context.Context, store.IPIntelligence) error
}

type Options struct {
	Endpoint         string
	Client           *http.Client
	Now              func() time.Time
	Timeout          time.Duration
	Workers          int
	MaxLookupsPerRun int
}

type Resolver struct {
	cache            Cache
	endpoint         *url.URL
	client           *http.Client
	now              func() time.Time
	timeout          time.Duration
	workers          int
	maxLookupsPerRun int
	mu               sync.Mutex
}

var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// NormalizePublic returns a canonical address only when it is a globally
// routable IP that is safe to submit to a public IP database.
func NormalizePublic(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return "", false
	}
	for _, prefix := range reservedPrefixes {
		if prefix.Contains(addr) {
			return "", false
		}
	}
	return addr.String(), true
}

func New(cache Cache, options Options) (*Resolver, error) {
	if cache == nil {
		return nil, errors.New("IP intelligence cache is not configured")
	}
	if strings.TrimSpace(options.Endpoint) == "" {
		options.Endpoint = DefaultEndpoint
	}
	endpoint, err := url.Parse(strings.TrimSpace(options.Endpoint))
	if err != nil || (endpoint.Scheme != "https" && endpoint.Scheme != "http") || endpoint.Host == "" {
		return nil, errors.New("IP intelligence endpoint must be an absolute http or https URL")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Timeout <= 0 {
		options.Timeout = DefaultTimeout
	}
	if options.Workers <= 0 {
		options.Workers = DefaultWorkers
	}
	if options.MaxLookupsPerRun <= 0 {
		options.MaxLookupsPerRun = DefaultMaxLookupsPerRun
	}
	client := options.Client
	if client == nil {
		client = &http.Client{Timeout: options.Timeout}
	}
	cloned := *client
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Resolver{
		cache: cache, endpoint: endpoint, client: &cloned, now: options.Now,
		timeout: options.Timeout, workers: options.Workers,
		maxLookupsPerRun: options.MaxLookupsPerRun,
	}, nil
}

// Enrich returns cached metadata and performs at most one external query for
// each previously unseen eligible IP. Failed and not-found results are cached
// as well, so refreshing the alert center never turns into a retry loop.
func (r *Resolver) Enrich(ctx context.Context, inputs []string) map[string]store.IPIntelligence {
	eligible := make([]string, 0, len(inputs))
	seen := make(map[string]struct{}, len(inputs))
	for _, raw := range inputs {
		ip, ok := NormalizePublic(raw)
		if !ok {
			continue
		}
		if _, exists := seen[ip]; exists {
			continue
		}
		seen[ip] = struct{}{}
		eligible = append(eligible, ip)
	}
	sort.Strings(eligible)
	result := make(map[string]store.IPIntelligence, len(eligible))
	if len(eligible) == 0 {
		return result
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	cached, err := r.cache.ListIPIntelligence(ctx, eligible)
	if err != nil {
		// A cache read failure must never cause a duplicate external query.
		return result
	}
	for _, record := range cached {
		result[record.IP] = record
	}
	missing := make([]string, 0, len(eligible))
	for _, ip := range eligible {
		if _, exists := result[ip]; !exists {
			missing = append(missing, ip)
		}
	}
	if len(missing) > r.maxLookupsPerRun {
		missing = missing[:r.maxLookupsPerRun]
	}
	if len(missing) == 0 {
		return result
	}

	jobs := make(chan string)
	records := make(chan store.IPIntelligence, len(missing))
	workers := r.workers
	if workers > len(missing) {
		workers = len(missing)
	}
	var group sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for ip := range jobs {
				lookupCtx, cancel := context.WithTimeout(ctx, r.timeout)
				record := r.lookup(lookupCtx, ip)
				cancel()
				if ctx.Err() != nil {
					continue
				}
				saveCtx, saveCancel := context.WithTimeout(context.Background(), r.timeout)
				_ = r.cache.SaveIPIntelligence(saveCtx, record)
				saveCancel()
				records <- record
			}
		}()
	}
	go func() {
		for _, ip := range missing {
			jobs <- ip
		}
		close(jobs)
		group.Wait()
		close(records)
	}()
	for record := range records {
		result[record.IP] = record
	}
	return result
}

type providerResponse struct {
	IP          string `json:"ip"`
	Success     bool   `json:"success"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
	Region      string `json:"region"`
	City        string `json:"city"`
	Timezone    struct {
		ID string `json:"id"`
	} `json:"timezone"`
	Connection struct {
		ASN uint32 `json:"asn"`
		Org string `json:"org"`
		ISP string `json:"isp"`
	} `json:"connection"`
}

func (r *Resolver) lookup(ctx context.Context, ip string) store.IPIntelligence {
	record := store.IPIntelligence{
		IP: ip, Status: store.IPIntelStatusFailed, Provider: r.provider(),
		QueriedAt: r.now().UTC(),
	}
	endpoint := *r.endpoint
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/" + url.PathEscape(ip)
	query := endpoint.Query()
	query.Set("fields", "ip,success,country,country_code,region,city,timezone,connection")
	endpoint.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return record
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "Argus-SIEM/1.0")
	response, err := r.client.Do(request)
	if err != nil {
		return record
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return record
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		return record
	}
	var answer providerResponse
	if err := json.Unmarshal(raw, &answer); err != nil {
		return record
	}
	if answer.IP != "" && answer.IP != ip {
		return record
	}
	if !answer.Success {
		record.Status = store.IPIntelStatusNotFound
		return record
	}
	record.Status = store.IPIntelStatusResolved
	record.Country = bounded(answer.Country, 128)
	record.CountryCode = bounded(strings.ToUpper(answer.CountryCode), 8)
	record.Region = bounded(answer.Region, 128)
	record.City = bounded(answer.City, 128)
	record.Timezone = bounded(answer.Timezone.ID, 64)
	record.ASN = answer.Connection.ASN
	record.ASOrg = bounded(answer.Connection.Org, 255)
	record.ISP = bounded(answer.Connection.ISP, 255)
	return record
}

func (r *Resolver) provider() string {
	return bounded(r.endpoint.Hostname(), 128)
}

func bounded(value string, limit int) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) > limit {
		value = string(runes[:limit])
	}
	return value
}
