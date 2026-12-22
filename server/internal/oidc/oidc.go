package oidc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

var (
	ErrInvalidState = errors.New("invalid or expired OIDC state")
	ErrForbidden    = errors.New("OIDC user lacks sec:admin")
	ErrInvalidToken = errors.New("invalid OIDC identity token")
	ErrTooManyFlows = errors.New("too many pending OIDC logins from this source")
)

const (
	maxPendingFlows     = 1024
	maxPendingPerSource = 32
	pendingFlowTTL      = 10 * time.Minute
)

type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	AdminUsers   []string
}

type Identity struct {
	Subject  string
	Username string
	Name     string
	Email    string
}

type Start struct {
	AuthorizationURL string
	State            string
}

type flow struct {
	nonce     string
	verifier  string
	source    string
	createdAt time.Time
	expiresAt time.Time
}

type Manager struct {
	cfg Config

	mu         sync.Mutex
	discovered *gooidc.Provider
	oauth      *oauth2.Config
	flows      map[string]flow
	adminUsers map[string]struct{}
}

func NewManager(cfg Config) *Manager {
	adminUsers := make(map[string]struct{}, len(cfg.AdminUsers))
	for _, username := range cfg.AdminUsers {
		username = strings.ToLower(strings.TrimSpace(username))
		if username != "" {
			adminUsers[username] = struct{}{}
		}
	}
	return &Manager{cfg: cfg, flows: make(map[string]flow), adminUsers: adminUsers}
}

func (m *Manager) Enabled() bool {
	return m != nil && strings.TrimSpace(m.cfg.Issuer) != "" &&
		strings.TrimSpace(m.cfg.ClientID) != "" && strings.TrimSpace(m.cfg.RedirectURL) != ""
}

func (m *Manager) LoginURL() string {
	if !m.Enabled() {
		return ""
	}
	return "/api/v1/auth/oidc/login"
}

func (m *Manager) identityProvider(ctx context.Context) (*gooidc.Provider, *oauth2.Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.discovered != nil {
		return m.discovered, m.oauth, nil
	}
	provider, err := gooidc.NewProvider(ctx, m.cfg.Issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("discover OIDC provider: %w", err)
	}
	m.discovered = provider
	m.oauth = &oauth2.Config{
		ClientID:     m.cfg.ClientID,
		ClientSecret: m.cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  m.cfg.RedirectURL,
		Scopes:       []string{gooidc.ScopeOpenID, "profile", "email", "roles"},
	}
	return m.discovered, m.oauth, nil
}

func (m *Manager) Begin(ctx context.Context) (Start, error) {
	return m.BeginFor(ctx, "local")
}

func (m *Manager) BeginFor(ctx context.Context, source string) (Start, error) {
	if !m.Enabled() {
		return Start{}, errors.New("OIDC is not enabled")
	}
	_, oauthConfig, err := m.identityProvider(ctx)
	if err != nil {
		return Start{}, err
	}
	state, err := randomValue(32)
	if err != nil {
		return Start{}, err
	}
	nonce, err := randomValue(32)
	if err != nil {
		return Start{}, err
	}
	verifier := oauth2.GenerateVerifier()
	source = strings.TrimSpace(source)
	if source == "" {
		source = "unknown"
	}
	now := time.Now()
	m.mu.Lock()
	sourceCount := 0
	var oldestState string
	var oldestCreated time.Time
	for key, item := range m.flows {
		if !item.expiresAt.After(now) {
			delete(m.flows, key)
			continue
		}
		if item.source == source {
			sourceCount++
		}
		if oldestState == "" || item.createdAt.Before(oldestCreated) ||
			(item.createdAt.Equal(oldestCreated) && key < oldestState) {
			oldestState, oldestCreated = key, item.createdAt
		}
	}
	if sourceCount >= maxPendingPerSource {
		m.mu.Unlock()
		return Start{}, ErrTooManyFlows
	}
	if len(m.flows) >= maxPendingFlows && oldestState != "" {
		delete(m.flows, oldestState)
	}
	m.flows[state] = flow{
		nonce: nonce, verifier: verifier, source: source,
		createdAt: now, expiresAt: now.Add(pendingFlowTTL),
	}
	m.mu.Unlock()
	return Start{AuthorizationURL: oauthConfig.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("nonce", nonce),
	), State: state}, nil
}

func (m *Manager) Complete(ctx context.Context, state, code string) (Identity, error) {
	if !m.Enabled() {
		return Identity{}, errors.New("OIDC is not enabled")
	}
	now := time.Now()
	m.mu.Lock()
	pending, ok := m.flows[state]
	if ok {
		delete(m.flows, state)
	}
	m.mu.Unlock()
	if !ok || !pending.expiresAt.After(now) || strings.TrimSpace(code) == "" {
		return Identity{}, ErrInvalidState
	}
	provider, oauthConfig, err := m.identityProvider(ctx)
	if err != nil {
		return Identity{}, err
	}
	token, err := oauthConfig.Exchange(ctx, code, oauth2.VerifierOption(pending.verifier))
	if err != nil {
		return Identity{}, fmt.Errorf("exchange OIDC code: %w", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return Identity{}, ErrInvalidToken
	}
	idToken, err := provider.Verifier(&gooidc.Config{ClientID: m.cfg.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if idToken.Nonce != pending.nonce {
		return Identity{}, ErrInvalidToken
	}
	var claims struct {
		Subject           string   `json:"sub"`
		PreferredUsername string   `json:"preferred_username"`
		Name              string   `json:"name"`
		Email             string   `json:"email"`
		Roles             []string `json:"roles"`
		RealmAccess       struct {
			Roles []string `json:"roles"`
		} `json:"realm_access"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	username := safeUsername(firstNonEmpty(claims.PreferredUsername, claims.Email, claims.Subject))
	if username == "" {
		return Identity{}, ErrInvalidToken
	}
	if !m.isAdmin(username, claims.Roles) && !hasAdminRole(claims.RealmAccess.Roles) {
		return Identity{}, ErrForbidden
	}
	return Identity{
		Subject: claims.Subject, Username: username, Name: claims.Name, Email: claims.Email,
	}, nil
}

func (m *Manager) isAdmin(username string, roles []string) bool {
	if hasAdminRole(roles) {
		return true
	}
	_, ok := m.adminUsers[strings.ToLower(username)]
	return ok
}

func (m *Manager) Cancel(state string) {
	if m == nil || state == "" {
		return
	}
	m.mu.Lock()
	delete(m.flows, state)
	m.mu.Unlock()
}

func hasAdminRole(roles []string) bool {
	for _, role := range roles {
		if role == "sec:admin" {
			return true
		}
	}
	return false
}

func safeUsername(value string) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) > 255 {
		value = string(runes[:255])
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return ""
		}
	}
	return value
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func randomValue(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
