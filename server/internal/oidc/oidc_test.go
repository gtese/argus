package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type mockIDP struct {
	server         *httptest.Server
	key            *rsa.PrivateKey
	nonce          string
	challenge      string
	roles          []string
	username       string
	issueNonce     string
	code           string
	clientID       string
	clientSecret   string
	seenPKCE       bool
	seenClientAuth bool
}

func newMockIDP(t *testing.T) *mockIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockIDP{
		key: key, roles: []string{"sec:admin"}, username: "alice", code: "auth-code",
		clientID: "sec", clientSecret: "client-secret",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", m.discovery)
	mux.HandleFunc("/keys", m.jwks)
	mux.HandleFunc("/token", m.token)
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockIDP) discovery(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                m.server.URL,
		"authorization_endpoint":                m.server.URL + "/auth",
		"token_endpoint":                        m.server.URL + "/token",
		"jwks_uri":                              m.server.URL + "/keys",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
	})
}

func (m *mockIDP) jwks(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(m.key.PublicKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(m.key.PublicKey.E)).Bytes()),
	}}})
}

func (m *mockIDP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	id, secret, ok := r.BasicAuth()
	if ok && id == m.clientID && secret == m.clientSecret {
		m.seenClientAuth = true
	}
	if !ok && r.Form.Get("client_id") == m.clientID && r.Form.Get("client_secret") == m.clientSecret {
		m.seenClientAuth = true
	}
	verifier := r.Form.Get("code_verifier")
	challenge := base64.RawURLEncoding.EncodeToString(sha256Sum([]byte(verifier)))
	m.seenPKCE = challenge == m.challenge
	if !m.seenClientAuth || !m.seenPKCE || r.Form.Get("code") != m.code {
		http.Error(w, "invalid grant", http.StatusBadRequest)
		return
	}
	nonce := m.nonce
	if m.issueNonce != "" {
		nonce = m.issueNonce
	}
	now := time.Now()
	token := m.signToken(map[string]any{
		"iss": m.server.URL, "sub": "user-subject", "aud": m.clientID,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": nonce,
		"preferred_username": m.username, "name": "Alice", "email": "alice@tri.local",
		"roles": m.roles,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "ephemeral-access-token", "token_type": "Bearer", "id_token": token,
	})
}

func sha256Sum(value []byte) []byte {
	sum := sha256.Sum256(value)
	return sum[:]
}

func (m *mockIDP) signToken(claims map[string]any) string {
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "test-key"})
	payload, _ := json.Marshal(claims)
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func (m *mockIDP) acceptStart(t *testing.T, authURL string) (state string) {
	t.Helper()
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	m.nonce = query.Get("nonce")
	m.challenge = query.Get("code_challenge")
	if query.Get("code_challenge_method") != "S256" || m.challenge == "" || m.nonce == "" {
		t.Fatalf("authorization request lacks PKCE/nonce: %s", authURL)
	}
	if query.Get("client_id") != m.clientID || query.Get("redirect_uri") != "https://sec.tri.local/api/v1/auth/oidc/callback" {
		t.Fatalf("unexpected client_id or redirect_uri: %s", authURL)
	}
	if !strings.Contains(query.Get("scope"), "openid") || !strings.Contains(query.Get("scope"), "roles") {
		t.Fatalf("unexpected scopes: %q", query.Get("scope"))
	}
	return query.Get("state")
}

func TestManagerCompletesPKCEFlowAndVerifiesNonceAndRole(t *testing.T) {
	idp := newMockIDP(t)
	manager := NewManager(Config{
		Issuer: idp.server.URL, ClientID: idp.clientID, ClientSecret: idp.clientSecret,
		RedirectURL: "https://sec.tri.local/api/v1/auth/oidc/callback",
	})
	start, err := manager.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	state := idp.acceptStart(t, start.AuthorizationURL)
	if state != start.State {
		t.Fatalf("state = %q, want %q", state, start.State)
	}
	identity, err := manager.Complete(t.Context(), state, idp.code)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Username != "alice" || identity.Subject != "user-subject" || !idp.seenPKCE || !idp.seenClientAuth {
		t.Fatalf("identity = %#v, PKCE=%v clientAuth=%v", identity, idp.seenPKCE, idp.seenClientAuth)
	}
	if _, err := manager.Complete(t.Context(), state, idp.code); err != ErrInvalidState {
		t.Fatalf("reused state error = %v", err)
	}
}

func TestManagerRejectsWrongNonceAndMissingAdminRole(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wrongNonce bool
		roles      []string
		want       error
	}{
		{"wrong nonce", true, []string{"sec:admin"}, ErrInvalidToken},
		{"missing admin role", false, []string{"other"}, ErrForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp := newMockIDP(t)
			idp.roles = tc.roles
			if tc.wrongNonce {
				idp.issueNonce = "wrong"
			}
			manager := NewManager(Config{
				Issuer: idp.server.URL, ClientID: idp.clientID, ClientSecret: idp.clientSecret,
				RedirectURL: "https://sec.tri.local/api/v1/auth/oidc/callback",
			})
			start, err := manager.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			_ = idp.acceptStart(t, start.AuthorizationURL)
			_, err = manager.Complete(t.Context(), start.State, idp.code)
			if err != tc.want {
				t.Fatalf("Complete() error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSafeUsernameRejectsControlCharacters(t *testing.T) {
	if safeUsername("alice\nrole") != "" {
		t.Fatal("safeUsername accepted control characters")
	}
	if got := safeUsername(fmt.Sprintf(" %s ", "a")); got != "a" {
		t.Fatalf("safeUsername trim = %q", got)
	}
}

func TestManagerAllowsExplicitOIDCAdminWithoutRoleClaim(t *testing.T) {
	idp := newMockIDP(t)
	idp.roles = []string{"other"}
	idp.username = "PanHongYang"
	manager := NewManager(Config{
		Issuer: idp.server.URL, ClientID: idp.clientID, ClientSecret: idp.clientSecret,
		RedirectURL: "https://sec.tri.local/api/v1/auth/oidc/callback",
		AdminUsers:  []string{"panhongyang"},
	})
	start, err := manager.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = idp.acceptStart(t, start.AuthorizationURL)
	identity, err := manager.Complete(t.Context(), start.State, idp.code)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Username != "PanHongYang" {
		t.Fatalf("identity.Username = %q", identity.Username)
	}
}

func TestManagerRejectsUnlistedOIDCUserWithoutRoleClaim(t *testing.T) {
	idp := newMockIDP(t)
	idp.roles = []string{"other"}
	idp.username = "wangxinyao"
	manager := NewManager(Config{
		Issuer: idp.server.URL, ClientID: idp.clientID, ClientSecret: idp.clientSecret,
		RedirectURL: "https://sec.tri.local/api/v1/auth/oidc/callback",
		AdminUsers:  []string{"panhongyang"},
	})
	start, err := manager.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = idp.acceptStart(t, start.AuthorizationURL)
	if _, err := manager.Complete(t.Context(), start.State, idp.code); err != ErrForbidden {
		t.Fatalf("Complete() error = %v, want ErrForbidden", err)
	}
}

func TestPendingFlowsArePerSourceBoundedAndGloballyEvicted(t *testing.T) {
	idp := newMockIDP(t)
	manager := NewManager(Config{
		Issuer: idp.server.URL, ClientID: idp.clientID, ClientSecret: idp.clientSecret,
		RedirectURL: "https://sec.tri.local/api/v1/auth/oidc/callback",
	})
	for i := 0; i < maxPendingPerSource; i++ {
		if _, err := manager.BeginFor(t.Context(), "172.16.50.10"); err != nil {
			t.Fatalf("BeginFor(%d) error = %v", i, err)
		}
	}
	if _, err := manager.BeginFor(t.Context(), "172.16.50.10"); err != ErrTooManyFlows {
		t.Fatalf("per-source overflow error = %v, want ErrTooManyFlows", err)
	}

	manager = NewManager(Config{
		Issuer: idp.server.URL, ClientID: idp.clientID, ClientSecret: idp.clientSecret,
		RedirectURL: "https://sec.tri.local/api/v1/auth/oidc/callback",
	})
	for i := 0; i < maxPendingFlows; i++ {
		if _, err := manager.BeginFor(t.Context(), fmt.Sprintf("source-%d", i)); err != nil {
			t.Fatalf("BeginFor global %d error = %v", i, err)
		}
	}
	manager.mu.Lock()
	oldestState := ""
	var oldest time.Time
	for state, pending := range manager.flows {
		if oldestState == "" || pending.createdAt.Before(oldest) {
			oldestState, oldest = state, pending.createdAt
		}
	}
	manager.mu.Unlock()
	if _, err := manager.BeginFor(t.Context(), "new-source"); err != nil {
		t.Fatalf("BeginFor at global capacity error = %v", err)
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if len(manager.flows) != maxPendingFlows {
		t.Fatalf("flow count = %d, want %d", len(manager.flows), maxPendingFlows)
	}
	if _, stillPresent := manager.flows[oldestState]; stillPresent {
		t.Fatal("oldest pending flow was not evicted at global capacity")
	}
}
