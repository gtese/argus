package store

import (
	"testing"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

func TestProxyExternalAlertIsObservationNotAllowDecision(t *testing.T) {
	now := time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)
	event := v1.Event{
		ID: "0190f5be-6c00-7000-8000-000000040001", DeviceID: "device-1",
		CollectedAt: now, Kind: v1.EventKindNetworkConnect,
		Actor:   &v1.Actor{UID: 1423602105, Username: "wangxinyao", AccountSource: "ad"},
		Process: &v1.Process{PID: 2358969, Executable: "/home/wangxinyao/.local/opt/antigravity/agy"},
		Flow: &v1.Flow{
			DestinationIP: "172.16.10.253", DestinationPort: 3129, Protocol: "tcp",
			Domain: "daily-cloudcode-pa.googleapis.com", DomainSource: "proxy_connect",
			DomainVisibility: v1.VisibilityKnown, ViaProxy: true,
		},
	}
	known := newExternalAlert("alert-1", "key-1", event, "wangxinyao", event.Process.Executable, now)
	if known.Severity != "medium" || known.Title != "External domain observed through proxy" ||
		known.DestinationDomain != "daily-cloudcode-pa.googleapis.com" ||
		known.Evidence["decision_basis"] != "observed_only" ||
		known.Evidence["domain_source"] != "proxy_connect" ||
		known.Evidence["proxy_transport"] != true {
		t.Fatalf("known proxy alert = %#v", known)
	}
	unknownEvent := event
	flow := *event.Flow
	flow.Domain, flow.DomainSource, flow.DomainVisibility = "", "", v1.VisibilityUnknown
	unknownEvent.Flow = &flow
	unknown := newExternalAlert("alert-2", "key-2", unknownEvent, "wangxinyao", event.Process.Executable, now)
	if unknown.Severity != "medium" ||
		unknown.Title != "Proxy connection observed; final domain unresolved" ||
		unknown.Evidence["decision_basis"] != "observed_only" {
		t.Fatalf("unresolved proxy alert = %#v", unknown)
	}
}
