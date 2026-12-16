package ipintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gtese/argus/server/internal/store"
)

func TestResolverCachesSuccessfulAndFailedPublicLookups(t *testing.T) {
	var mu sync.Mutex
	hits := make(map[string]int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := strings.TrimPrefix(r.URL.Path, "/")
		mu.Lock()
		hits[ip]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if ip == "8.8.8.8" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{
			"ip":"34.54.185.247","success":true,"country":"United States",
			"country_code":"US","region":"Missouri","city":"Kansas City",
			"timezone":{"id":"America/Chicago"},
			"connection":{"asn":396982,"org":"Google LLC","isp":"Google LLC"}
		}`))
	}))
	defer server.Close()
	now := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
	resolver, err := New(store.NewMemoryStore(), Options{
		Endpoint: server.URL, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	first := resolver.Enrich(context.Background(), []string{
		"34.54.185.247", "8.8.8.8", "10.0.0.8", "192.168.9.5", "not-an-ip",
	})
	resolved := first["34.54.185.247"]
	if resolved.Status != store.IPIntelStatusResolved || resolved.Country != "United States" ||
		resolved.City != "Kansas City" || resolved.ASN != 396982 || resolved.ASOrg != "Google LLC" ||
		!resolved.QueriedAt.Equal(now) {
		t.Fatalf("resolved record = %+v", resolved)
	}
	if failed := first["8.8.8.8"]; failed.Status != store.IPIntelStatusFailed {
		t.Fatalf("failed record = %+v", failed)
	}
	if _, exists := first["10.0.0.8"]; exists {
		t.Fatal("private IP was queried or cached")
	}
	if hits["34.54.185.247"] != 1 || hits["8.8.8.8"] != 1 || len(hits) != 2 {
		t.Fatalf("provider hits after first enrichment = %#v", hits)
	}

	second := resolver.Enrich(context.Background(), []string{"34.54.185.247", "8.8.8.8"})
	if second["34.54.185.247"].Status != store.IPIntelStatusResolved ||
		second["8.8.8.8"].Status != store.IPIntelStatusFailed {
		t.Fatalf("cached records = %#v", second)
	}
	if hits["34.54.185.247"] != 1 || hits["8.8.8.8"] != 1 || len(hits) != 2 {
		t.Fatalf("provider was queried again: %#v", hits)
	}
}

func TestResolverCachesProviderNotFoundResponse(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":false}`))
	}))
	defer server.Close()
	resolver, err := New(store.NewMemoryStore(), Options{Endpoint: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		records := resolver.Enrich(context.Background(), []string{"1.1.1.1"})
		if records["1.1.1.1"].Status != store.IPIntelStatusNotFound {
			t.Fatalf("not-found record = %+v", records)
		}
	}
	if hits != 1 {
		t.Fatalf("provider hits = %d, want 1", hits)
	}
}

func TestResolverCachesProviderTimeoutWithoutRetrying(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		time.Sleep(80 * time.Millisecond)
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer server.Close()
	resolver, err := New(store.NewMemoryStore(), Options{
		Endpoint: server.URL, Timeout: 20 * time.Millisecond, Workers: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		records := resolver.Enrich(context.Background(), []string{"1.1.1.1"})
		if records["1.1.1.1"].Status != store.IPIntelStatusFailed {
			t.Fatalf("timed-out record = %+v", records)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 1 {
		t.Fatalf("provider hits after timeout = %d, want 1", hits)
	}
}

func TestNormalizePublicRejectsInternalAndReservedAddresses(t *testing.T) {
	for _, raw := range []string{
		"10.1.1.2", "172.16.50.135", "192.168.9.1", "127.0.0.1", "169.254.1.2",
		"100.64.1.2", "192.0.2.4", "203.0.113.8", "224.0.0.1", "2001:db8::1",
	} {
		if got, ok := NormalizePublic(raw); ok {
			t.Fatalf("NormalizePublic(%q) = %q, accepted reserved address", raw, got)
		}
	}
	if got, ok := NormalizePublic("34.54.185.247"); !ok || got != "34.54.185.247" {
		t.Fatalf("NormalizePublic(public) = %q, %v", got, ok)
	}
}
