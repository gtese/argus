package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gtese/argus/server/internal/ipintel"
	"github.com/gtese/argus/server/internal/store"
)

func TestAlertAPIEnrichesPublicIPOnceAndSkipsInternalAddresses(t *testing.T) {
	env := newTestEnv(t)
	var mu sync.Mutex
	hits := 0
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"ip":"34.54.185.247","success":true,"country":"United States",
			"country_code":"US","region":"Missouri","city":"Kansas City",
			"timezone":{"id":"America/Chicago"},
			"connection":{"asn":396982,"org":"Google LLC","isp":"Google LLC"}
		}`))
	}))
	defer provider.Close()
	resolver, err := ipintel.New(env.store, ipintel.Options{Endpoint: provider.URL})
	if err != nil {
		t.Fatal(err)
	}
	service := env.service
	service.IPIntel = resolver
	admin := NewAdminHandler(service)
	cookie := env.login(t)
	seedAlertForCenter(t, env, store.Alert{
		Kind: "external_destination", Severity: "high", Title: "External destination observed",
		DeviceID: "11111111-1111-4111-8111-111111111111", Actor: "linyiyao",
		DestinationIP: "34.54.185.247", DestinationPort: 443,
	}, env.now)
	seedAlertForCenter(t, env, store.Alert{
		Kind: "remote_session_egress", Severity: "high", Title: "Internal remote client",
		DeviceID: "11111111-1111-4111-8111-111111111111", Actor: "linyiyao",
		DestinationIP: "10.1.1.8",
	}, env.now)

	var page store.AlertPage
	for range 2 {
		resp := perform(t, admin, http.MethodGet, "/api/v1/alerts?status=all", nil,
			map[string]string{"Cookie": cookie})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("alerts status = %d", resp.StatusCode)
		}
		if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
			t.Fatal(err)
		}
		var public, internal bool
		for _, alert := range page.Alerts {
			switch alert.DestinationIP {
			case "34.54.185.247":
				public = alert.DestinationIPInfo != nil &&
					alert.DestinationIPInfo.Country == "United States" &&
					alert.DestinationIPInfo.ASN == 396982
			case "10.1.1.8":
				internal = alert.DestinationIPInfo == nil
			}
		}
		if !public || !internal {
			t.Fatalf("IP enrichment public=%v internal-skipped=%v alerts=%#v", public, internal, page.Alerts)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 1 {
		t.Fatalf("provider hits = %d, want one cached query", hits)
	}
}
