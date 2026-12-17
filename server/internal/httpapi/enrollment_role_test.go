package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestEnrollmentRoleIsAssignedByToken(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.login(t)

	for _, tc := range []struct {
		name string
		body map[string]any
		role string
	}{
		{name: "legacy default", body: map[string]any{}, role: "agent"},
		{name: "explicit gateway", body: map[string]any{"role": "gateway", "label": "squid-253"}, role: "gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens", tc.body,
				map[string]string{"Cookie": cookie})
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("token status = %d", resp.StatusCode)
			}
			var token struct {
				Token       string `json:"token"`
				Role        string `json:"role"`
				InstallHint string `json:"install_hint"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&token); err != nil {
				t.Fatal(err)
			}
			if token.Role != tc.role {
				t.Fatalf("token role = %q, want %q", token.Role, tc.role)
			}
			_, csr := makeCSR(t)
			resp = perform(t, env.agent, http.MethodPost, "/agent/v1/enroll", map[string]any{
				"token": token.Token, "csr_pem": csr, "hostname": "source-" + tc.name,
				"ip": "172.16.50.135", "agent_version": "test",
			}, nil)
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("enroll status = %d", resp.StatusCode)
			}
			var enrolled struct {
				DeviceID string `json:"device_id"`
				Role     string `json:"role"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&enrolled); err != nil {
				t.Fatal(err)
			}
			if enrolled.Role != tc.role {
				t.Fatalf("enrolled role = %q, want %q", enrolled.Role, tc.role)
			}
			device, err := env.store.GetDevice(t.Context(), enrolled.DeviceID)
			if err != nil {
				t.Fatal(err)
			}
			if device.Role != tc.role {
				t.Fatalf("stored role = %q, want %q", device.Role, tc.role)
			}
		})
	}
}

func TestEnrollmentRejectsUnknownRoleAndClientSuppliedRole(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens",
		map[string]any{"role": "administrator"}, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid role status = %d, want 400", resp.StatusCode)
	}

	resp = perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens",
		map[string]any{}, map[string]string{"Cookie": cookie})
	var token struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&token); err != nil {
		t.Fatal(err)
	}
	_, csr := makeCSR(t)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/enroll", map[string]any{
		"token": token.Token, "csr_pem": csr, "hostname": "spoof-attempt",
		"ip": "172.16.50.135", "agent_version": "test", "role": "gateway",
	}, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("client-supplied role status = %d, want 400", resp.StatusCode)
	}
}

func TestRenewalPreservesGatewayRole(t *testing.T) {
	env := newTestEnv(t)
	cookie := env.login(t)
	resp := perform(t, env.admin, http.MethodPost, "/api/v1/enrollment-tokens",
		map[string]any{"role": "gateway"}, map[string]string{"Cookie": cookie})
	var token struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&token); err != nil {
		t.Fatal(err)
	}
	_, csr := makeCSR(t)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/enroll", map[string]any{
		"token": token.Token, "csr_pem": csr, "hostname": "gateway-253",
		"ip": "172.16.10.253", "agent_version": "gateway-relay/test",
	}, nil)
	var enrolled struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&enrolled); err != nil {
		t.Fatal(err)
	}
	_, renewedCSR := makeCSR(t)
	resp = perform(t, env.agent, http.MethodPost, "/agent/v1/renew",
		map[string]any{"csr_pem": renewedCSR}, renewalHeaders(enrolled.DeviceID))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renew status = %d", resp.StatusCode)
	}
	var renewed struct {
		Role string `json:"role"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&renewed); err != nil {
		t.Fatal(err)
	}
	if renewed.Role != "gateway" {
		t.Fatalf("renewed role = %q, want gateway", renewed.Role)
	}
}
