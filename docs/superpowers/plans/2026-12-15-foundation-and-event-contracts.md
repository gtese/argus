# Argus Foundation and Event Contracts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Establish a buildable Argus repository with versioned event contracts, privacy-safe command redaction, canonical tamper-evident batch encoding, and a minimal control-plane health surface.

**Architecture:** Use a Go workspace with independent `contracts` and `server` modules so parallel agents can update modules without contending on one dependency graph. Contracts are pure Go with no database or transport dependency. The first server module uses `net/http` and exposes only a health endpoint; persistence, authentication, and ingestion follow in their own plans against these frozen interfaces.

**Tech Stack:** Go 1.24+, PostgreSQL 16 (reserved for the next plan), Node.js/React (later web plan), GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md`

## Global Constraints

- Phase one supports Rocky Linux 8 only; Ubuntu and desktop operating systems are outside acceptance.
- Phase one is monitor-and-audit only. It must not add automatic blocking, health scoring, or zero-trust decisions.
- Never write, modify, delete, remount, or traverse `/eda/apps`, `/eda/workspace`, or `/nas_cifs/pdk/` in code, tests, fixtures, scans, or deployment scripts.
- Never persist raw passwords, API keys, tokens, private keys, private-key passphrases, or complete outbound payloads.
- Client queue limit is 2 GiB; at least 72 hours must be retained when storage permits; online retention is 30 days and archive retention is 180 days.
- Client steady-state CPU must be <= 2%, resident memory <= 256 MiB, and collection must never block business processes, SSH login, or networking.
- Management UI is `sec.tri.local:443`; client mTLS ingress is `sec.tri.local:8443`.
- The scan allowlist begins with `172.16.50.0/24`; arbitrary CIDRs are forbidden.
- Production source, credentials, and real corporate data must never enter tests or Git history.
- Every production behavior change starts with a failing test, ends with a passing test, and is committed independently.

---

### Task 1: Go workspace and repository boundaries

**Files:**
- Create: `.gitignore`
- Create: `.editorconfig`
- Create: `go.work`
- Create: `contracts/go.mod`
- Create: `server/go.mod`
- Create: `Makefile`
- Test: `scripts/check-layout.sh`

**Interfaces:**
- Consumes: none.
- Produces: module path `github.com/gtese/argus/contracts`, server module `github.com/gtese/argus/server`, and root commands `make test` and `make check`.

- [ ] **Step 1: Write the repository-layout check**

Create `scripts/check-layout.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail

required=(
  "contracts/go.mod"
  "server/go.mod"
  "go.work"
)

for path in "${required[@]}"; do
  if [[ ! -f "$path" ]]; then
    echo "missing required path: $path" >&2
    exit 1
  fi
done
```

- [ ] **Step 2: Run the check and verify failure**

Run: `bash scripts/check-layout.sh`

Expected: exit 1 with `missing required path: contracts/go.mod`.

- [ ] **Step 3: Create the workspace and module files**

Create `contracts/go.mod`:

```go
module github.com/gtese/argus/contracts

go 1.24
```

Create `server/go.mod`:

```go
module github.com/gtese/argus/server

go 1.24

require github.com/gtese/argus/contracts v0.0.0

replace github.com/gtese/argus/contracts => ../contracts
```

Create `go.work`:

```go
go 1.24

use (
	./contracts
	./server
)
```

Create `.gitignore`:

```gitignore
.DS_Store
.env
.env.*
!.env.example
bin/
dist/
coverage/
*.test
*.out
node_modules/
web/dist/
*.pem
*.key
*.pfx
```

Create `.editorconfig`:

```ini
root = true

[*]
charset = utf-8
end_of_line = lf
insert_final_newline = true
trim_trailing_whitespace = true

[*.go]
indent_style = tab

[*.{md,yml,yaml,json,ts,tsx}]
indent_style = space
indent_size = 2
```

Create `Makefile`:

```makefile
.PHONY: check test

check:
	bash scripts/check-layout.sh

test:
	go test ./...
```

- [ ] **Step 4: Verify the workspace**

Run: `chmod +x scripts/check-layout.sh && make check && make test`

Expected: both commands exit 0; `go test ./...` reports no test files or runs no package tests without failure.

- [ ] **Step 5: Commit**

```bash
git add .gitignore .editorconfig go.work contracts/go.mod server/go.mod Makefile scripts/check-layout.sh
git commit -m "chore: establish Argus Go workspace"
```

### Task 2: Versioned event model

**Files:**
- Create: `contracts/v1/types.go`
- Create: `contracts/v1/validate.go`
- Test: `contracts/v1/validate_test.go`

**Interfaces:**
- Consumes: Go standard library only.
- Produces:
  - `type Event`, `type Batch`, `type EventKind`, `type ClockTrust`, `type Visibility`, `type Actor`, `type Process`, `type Flow`, `type ContentEvidence`
  - `func (e Event) Validate() error`
  - `func (b Batch) Validate() error`
  - constants such as `EventKindProcessExec`, `ClockTrustReliable`, `ContentVisibilityScanned`

- [ ] **Step 1: Write failing validation tests**

Create `contracts/v1/validate_test.go`:

```go
package v1

import (
	"strings"
	"testing"
	"time"
)

func validProcessEvent() Event {
	return Event{
		ID:            "0190f5be-6c00-7000-8000-000000000001",
		SchemaVersion: "1.0",
		DeviceID:      "0190f5be-6c00-7000-8000-000000000010",
		Sequence:      1,
		CollectedAt:   time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC),
		ClockTrust:    ClockTrustReliable,
		Kind:          EventKindProcessExec,
		Host:          Host{Hostname: "trivm135", IP: "172.16.50.135"},
		Actor:         &Actor{UID: 1000, EUID: 1000, Username: "linyiyao"},
		Process:       &Process{PID: 123, PPID: 1, Executable: "/usr/bin/curl", Args: []string{"curl", "https://example.com"}},
	}
}

func TestEventValidateAcceptsProcessExec(t *testing.T) {
	if err := validProcessEvent().Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestEventValidateRejectsUnknownKind(t *testing.T) {
	e := validProcessEvent()
	e.Kind = EventKind("unknown")
	err := e.Validate()
	if err == nil || !strings.Contains(err.Error(), "kind") {
		t.Fatalf("Validate() error = %v, want kind error", err)
	}
}

func TestEventValidateRequiresProcessForProcessEvent(t *testing.T) {
	e := validProcessEvent()
	e.Process = nil
	err := e.Validate()
	if err == nil || !strings.Contains(err.Error(), "process") {
		t.Fatalf("Validate() error = %v, want process error", err)
	}
}

func TestBatchValidateRejectsDuplicateEventIDs(t *testing.T) {
	e := validProcessEvent()
	b := Batch{SchemaVersion: "1.0", BatchID: "0190f5be-6c00-7000-8000-000000000020", Events: []Event{e, e}}
	err := b.Validate()
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("Validate() error = %v, want duplicate error", err)
	}
}
```

- [ ] **Step 2: Run tests and verify failure**

Run: `go test ./contracts/v1`

Expected: compilation failure because `Event`, `Batch`, and related types are undefined.

- [ ] **Step 3: Implement event types**

Create `contracts/v1/types.go`:

```go
package v1

import "time"

const SchemaVersion = "1.0"

type EventKind string

const (
	EventKindSessionStart    EventKind = "session.start"
	EventKindSessionEnd      EventKind = "session.end"
	EventKindAuthFailure     EventKind = "auth.failure"
	EventKindSudoExec        EventKind = "sudo.exec"
	EventKindProcessExec     EventKind = "process.exec"
	EventKindProcessExit     EventKind = "process.exit"
	EventKindNetworkConnect  EventKind = "network.connect"
	EventKindContentMatch    EventKind = "content.match"
	EventKindInventorySudo   EventKind = "inventory.sudo"
	EventKindInventoryFW     EventKind = "inventory.firewall"
	EventKindInventoryPatch  EventKind = "inventory.patch"
	EventKindClientHeartbeat EventKind = "client.heartbeat"
	EventKindClientDegraded  EventKind = "client.degraded"
)

type ClockTrust string

const (
	ClockTrustReliable   ClockTrust = "reliable"
	ClockTrustUnreliable ClockTrust = "unreliable"
)

type Visibility string

const (
	VisibilityKnown       Visibility = "known"
	VisibilityUnknown     Visibility = "unknown"
	VisibilityScanned     Visibility = "scanned"
	VisibilityUnsupported Visibility = "unsupported"
	VisibilityDeferred    Visibility = "deferred"
	VisibilityNone        Visibility = "none"
)

type Host struct {
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
}

type Actor struct {
	UID       uint32 `json:"uid"`
	EUID      uint32 `json:"euid"`
	Username  string `json:"username"`
	SessionID string `json:"session_id,omitempty"`
}

type Process struct {
	PID        int      `json:"pid"`
	PPID       int      `json:"ppid"`
	Executable string   `json:"executable"`
	Args       []string `json:"args,omitempty"`
	WorkDir    string   `json:"workdir,omitempty"`
}

type Flow struct {
	SourceIP          string     `json:"source_ip,omitempty"`
	SourcePort        uint16     `json:"source_port,omitempty"`
	DestinationIP     string     `json:"destination_ip"`
	DestinationPort   uint16     `json:"destination_port"`
	Protocol          string     `json:"protocol"`
	Domain            string     `json:"domain,omitempty"`
	DomainSource      string     `json:"domain_source,omitempty"`
	DomainVisibility  Visibility `json:"domain_visibility"`
	ViaProxy          bool       `json:"via_proxy"`
	BytesOut          uint64     `json:"bytes_out,omitempty"`
	DurationMillis    uint64     `json:"duration_ms,omitempty"`
	WhitelistDecision string     `json:"whitelist_decision,omitempty"`
}

type ContentEvidence struct {
	Visibility  Visibility `json:"visibility"`
	RuleIDs     []string   `json:"rule_ids,omitempty"`
	ContentType string     `json:"content_type,omitempty"`
	MatchCount  int        `json:"match_count,omitempty"`
	MaskedHash  string     `json:"masked_hash,omitempty"`
}

type Event struct {
	ID            string            `json:"event_id"`
	SchemaVersion string            `json:"schema_version"`
	DeviceID      string            `json:"device_id"`
	Sequence      uint64            `json:"sequence"`
	CollectedAt   time.Time         `json:"collected_at"`
	ReceivedAt    *time.Time        `json:"received_at,omitempty"`
	ClockTrust    ClockTrust        `json:"clock_trust"`
	Kind          EventKind         `json:"kind"`
	Host          Host              `json:"host"`
	Actor         *Actor            `json:"actor,omitempty"`
	Process       *Process          `json:"process,omitempty"`
	Flow          *Flow             `json:"flow,omitempty"`
	Content       *ContentEvidence  `json:"content,omitempty"`
	Attributes    map[string]string `json:"attributes,omitempty"`
}

type Batch struct {
	SchemaVersion string  `json:"schema_version"`
	BatchID       string  `json:"batch_id"`
	DeviceID      string  `json:"device_id"`
	PrevChainHash string  `json:"prev_chain_hash"`
	BatchHash     string  `json:"batch_hash"`
	Signature     string  `json:"signature"`
	Events        []Event `json:"events"`
}
```

- [ ] **Step 4: Implement validation**

Create `contracts/v1/validate.go`:

```go
package v1

import (
	"fmt"
	"net/netip"
	"strings"
)

var validKinds = map[EventKind]struct{}{
	EventKindSessionStart: {}, EventKindSessionEnd: {}, EventKindAuthFailure: {},
	EventKindSudoExec: {}, EventKindProcessExec: {}, EventKindProcessExit: {},
	EventKindNetworkConnect: {}, EventKindContentMatch: {}, EventKindInventorySudo: {},
	EventKindInventoryFW: {}, EventKindInventoryPatch: {}, EventKindClientHeartbeat: {},
	EventKindClientDegraded: {},
}

func (e Event) Validate() error {
	if strings.TrimSpace(e.ID) == "" {
		return fmt.Errorf("event_id is required")
	}
	if e.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version must be %q", SchemaVersion)
	}
	if strings.TrimSpace(e.DeviceID) == "" {
		return fmt.Errorf("device_id is required")
	}
	if e.Sequence == 0 {
		return fmt.Errorf("sequence must be positive")
	}
	if e.CollectedAt.IsZero() {
		return fmt.Errorf("collected_at is required")
	}
	if _, ok := validKinds[e.Kind]; !ok {
		return fmt.Errorf("unsupported kind %q", e.Kind)
	}
	if e.ClockTrust != ClockTrustReliable && e.ClockTrust != ClockTrustUnreliable {
		return fmt.Errorf("invalid clock_trust %q", e.ClockTrust)
	}
	if strings.TrimSpace(e.Host.Hostname) == "" {
		return fmt.Errorf("host.hostname is required")
	}
	if _, err := netip.ParseAddr(e.Host.IP); err != nil {
		return fmt.Errorf("host.ip: %w", err)
	}
	switch e.Kind {
	case EventKindProcessExec, EventKindProcessExit, EventKindSudoExec:
		if e.Process == nil {
			return fmt.Errorf("process is required for %s", e.Kind)
		}
	case EventKindNetworkConnect:
		if e.Flow == nil {
			return fmt.Errorf("flow is required for network.connect")
		}
		if _, err := netip.ParseAddr(e.Flow.DestinationIP); err != nil {
			return fmt.Errorf("flow.destination_ip: %w", err)
		}
	case EventKindContentMatch:
		if e.Content == nil {
			return fmt.Errorf("content is required for content.match")
		}
	}
	return nil
}

func (b Batch) Validate() error {
	if b.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version must be %q", SchemaVersion)
	}
	if strings.TrimSpace(b.BatchID) == "" {
		return fmt.Errorf("batch_id is required")
	}
	if strings.TrimSpace(b.DeviceID) == "" {
		return fmt.Errorf("device_id is required")
	}
	if len(b.Events) == 0 {
		return fmt.Errorf("events must not be empty")
	}
	seen := make(map[string]struct{}, len(b.Events))
	for i, event := range b.Events {
		if err := event.Validate(); err != nil {
			return fmt.Errorf("events[%d]: %w", i, err)
		}
		if event.DeviceID != b.DeviceID {
			return fmt.Errorf("events[%d]: device_id does not match batch", i)
		}
		if _, exists := seen[event.ID]; exists {
			return fmt.Errorf("duplicate event_id %q", event.ID)
		}
		seen[event.ID] = struct{}{}
	}
	return nil
}
```

- [ ] **Step 5: Run tests**

Run: `go test ./contracts/v1`

Expected: all tests pass.

- [ ] **Step 6: Commit**

```bash
git add contracts/v1
git commit -m "feat: define versioned Argus event contracts"
```

### Task 3: Secret-safe command redaction

**Files:**
- Create: `contracts/v1/redact.go`
- Test: `contracts/v1/redact_test.go`

**Interfaces:**
- Consumes: `Process.Args` conventions from Task 2.
- Produces: `func RedactArgs(args []string) []string`.

- [ ] **Step 1: Write failing redaction tests**

Create `contracts/v1/redact_test.go`:

```go
package v1

import (
	"slices"
	"strings"
	"testing"
)

func TestRedactArgsMasksSecretFlagValues(t *testing.T) {
	got := RedactArgs([]string{"tool", "--password=hunter2", "--token", "abc123", "--url", "https://x.test/a?key=secret&x=1"})
	want := []string{"tool", "--password=[REDACTED]", "--token", "[REDACTED]", "--url", "https://x.test/a?key=%5BREDACTED%5D&x=1"}
	if !slices.Equal(got, want) {
		t.Fatalf("RedactArgs() = %#v, want %#v", got, want)
	}
	for _, item := range got {
		if strings.Contains(item, "hunter2") || strings.Contains(item, "abc123") || strings.Contains(item, "secret") {
			t.Fatalf("secret leaked in %#v", got)
		}
	}
}

func TestRedactArgsRedactsPEMBody(t *testing.T) {
	got := RedactArgs([]string{"printf", "-----BEGIN PRIVATE KEY-----", "body", "-----END PRIVATE KEY-----"})
	for _, item := range got {
		if item == "body" {
			t.Fatalf("PEM body leaked: %#v", got)
		}
	}
}
```

- [ ] **Step 2: Run tests and verify failure**

Run: `go test ./contracts/v1 -run TestRedact`

Expected: compilation failure because `RedactArgs` is undefined.

- [ ] **Step 3: Implement deterministic redaction**

Create `contracts/v1/redact.go`:

```go
package v1

import (
	"net/url"
	"strings"
)

var secretFlags = map[string]struct{}{
	"--password": {}, "--passwd": {}, "--token": {}, "--api-key": {},
	"--secret": {}, "--authorization": {}, "--private-key": {},
	"-p": {},
}

func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	redactNext := false
	inPEM := false
	for i, arg := range args {
		if inPEM {
			if strings.Contains(arg, "-----END ") {
				inPEM = false
			}
			out[i] = "[REDACTED]"
			continue
		}
		if strings.Contains(arg, "-----BEGIN ") && strings.Contains(arg, "PRIVATE KEY-----") {
			out[i] = arg
			inPEM = true
			continue
		}
		if redactNext {
			out[i] = "[REDACTED]"
			redactNext = false
			continue
		}
		key, value, hasValue := strings.Cut(arg, "=")
		if hasValue {
			if _, secret := secretFlags[key]; secret {
				out[i] = key + "=[REDACTED]"
				continue
			}
		}
		if _, secret := secretFlags[arg]; secret {
			out[i] = arg
			redactNext = true
			continue
		}
		if parsed, err := url.Parse(arg); err == nil && parsed.IsAbs() && parsed.RawQuery != "" {
			values := parsed.Query()
			for name := range values {
				lower := strings.ToLower(name)
				if strings.Contains(lower, "token") || strings.Contains(lower, "key") || strings.Contains(lower, "secret") {
					values.Set(name, "[REDACTED]")
				}
			}
			parsed.RawQuery = values.Encode()
			out[i] = parsed.String()
			continue
		}
		out[i] = arg
	}
	return out
}
```

- [ ] **Step 4: Run tests**

Run: `go test ./contracts/v1 -run TestRedact`

Expected: all tests pass.

- [ ] **Step 5: Commit**

```bash
git add contracts/v1/redact.go contracts/v1/redact_test.go
git commit -m "feat: redact secrets from captured command args"
```

### Task 4: Canonical hash chain for event batches

**Files:**
- Create: `contracts/v1/canonical.go`
- Test: `contracts/v1/canonical_test.go`

**Interfaces:**
- Consumes: `Event` and `Batch` from Task 2.
- Produces:
  - `func CanonicalJSON(v any) ([]byte, error)`
  - `func EventDigest(event Event) (string, error)`
  - `func ChainHash(previous string, events []Event) (string, error)`

- [ ] **Step 1: Write failing deterministic-encoding tests**

Create `contracts/v1/canonical_test.go`:

```go
package v1

import (
	"strings"
	"testing"
)

func TestCanonicalJSONSortsMapKeysAndOmitsHTMLChanges(t *testing.T) {
	input := map[string]any{"z": "<tag>", "a": 1}
	got, err := CanonicalJSON(input)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"a":1,"z":"<tag>"}`
	if string(got) != want {
		t.Fatalf("CanonicalJSON() = %s, want %s", got, want)
	}
}

func TestChainHashIsStableAndChangesWithPrevious(t *testing.T) {
	e := validProcessEvent()
	e.Attributes = map[string]string{"http": "<plain>"}
	a, err := ChainHash("", []Event{e})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ChainHash("", []Event{e})
	if err != nil {
		t.Fatal(err)
	}
	c, err := ChainHash(strings.Repeat("0", 64), []Event{e})
	if err != nil {
		t.Fatal(err)
	}
	if a != b || a == c || len(a) != 64 {
		t.Fatalf("unexpected hashes a=%s b=%s c=%s", a, b, c)
	}
}
```

- [ ] **Step 2: Run tests and verify failure**

Run: `go test ./contracts/v1 -run 'TestCanonical|TestChainHash'`

Expected: compilation failure because canonical helpers are undefined.

- [ ] **Step 3: Implement canonical encoding and chain hashes**

Create `contracts/v1/canonical.go`:

```go
package v1

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

func CanonicalJSON(v any) ([]byte, error) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

func EventDigest(event Event) (string, error) {
	raw, err := CanonicalJSON(event)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func ChainHash(previous string, events []Event) (string, error) {
	if previous != "" && (len(strings.TrimSpace(previous)) != 64 || !isHex(previous)) {
		return "", fmt.Errorf("previous chain hash must be 64 hex characters")
	}
	h := sha256.New()
	if _, err := io.WriteString(h, previous); err != nil {
		return "", err
	}
	for _, event := range events {
		digest, err := EventDigest(event)
		if err != nil {
			return "", err
		}
		if _, err := io.WriteString(h, "\n"+digest); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isHex(value string) bool {
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}
```

- [ ] **Step 4: Run all contract tests**

Run: `go test ./contracts/v1`

Expected: all tests pass.

- [ ] **Step 5: Commit**

```bash
git add contracts/v1/canonical.go contracts/v1/canonical_test.go
git commit -m "feat: add canonical event batch hash chain"
```

### Task 5: Minimal server process with health endpoint

**Files:**
- Create: `server/internal/config/config.go`
- Create: `server/internal/config/config_test.go`
- Create: `server/internal/httpapi/health.go`
- Create: `server/internal/httpapi/health_test.go`
- Create: `server/cmd/argus-server/main.go`

**Interfaces:**
- Consumes: `github.com/gtese/argus/contracts/v1` module from Tasks 2–4.
- Produces:
  - `config.Load(getenv func(string) string) (Config, error)`
  - `httpapi.NewHandler() http.Handler`
  - health response JSON `{"status":"ok","service":"argus-server","schema_version":"1.0"}`.

- [ ] **Step 1: Write failing config tests**

Create `server/internal/config/config_test.go`:

```go
package config

import "testing"

func TestLoadUsesSafeDefaults(t *testing.T) {
	cfg, err := Load(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != "127.0.0.1:8080" {
		t.Fatalf("ListenAddr = %q", cfg.ListenAddr)
	}
}

func TestLoadRejectsNonLoopbackWithoutExplicitOverride(t *testing.T) {
	_, err := Load(func(key string) string {
		if key == "ARGUS_LISTEN_ADDR" {
			return "0.0.0.0:8080"
		}
		return ""
	})
	if err == nil {
		t.Fatal("Load() accepted non-loopback bind without override")
	}
}
```

- [ ] **Step 2: Write failing health test**

Create `server/internal/httpapi/health_test.go`:

```go
package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealth(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	NewHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	const want = `{"status":"ok","service":"argus-server","schema_version":"1.0"}`
	if rec.Body.String() != want {
		t.Fatalf("body = %s, want %s", rec.Body.String(), want)
	}
}
```

- [ ] **Step 3: Run server tests and verify failure**

Run: `go test ./server/...`

Expected: compilation failure because the config and HTTP packages are undefined.

- [ ] **Step 4: Implement config**

Create `server/internal/config/config.go`:

```go
package config

import (
	"fmt"
	"net"
	"strings"
)

type Config struct {
	ListenAddr string
}

func Load(getenv func(string) string) (Config, error) {
	addr := strings.TrimSpace(getenv("ARGUS_LISTEN_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return Config{}, fmt.Errorf("ARGUS_LISTEN_ADDR: %w", err)
	}
	ip := net.ParseIP(host)
	if !strings.EqualFold(getenv("ARGUS_ALLOW_NON_LOOPBACK"), "true") && (ip == nil || !ip.IsLoopback()) {
		return Config{}, fmt.Errorf("ARGUS_LISTEN_ADDR must bind to loopback unless ARGUS_ALLOW_NON_LOOPBACK=true")
	}
	return Config{ListenAddr: addr}, nil
}
```

- [ ] **Step 5: Implement health handler and server entrypoint**

Create `server/internal/httpapi/health.go`:

```go
package httpapi

import (
	"net/http"

	v1 "github.com/gtese/argus/contracts/v1"
)

func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"argus-server","schema_version":"` + v1.SchemaVersion + `"}`))
	})
	return mux
}
```

Create `server/cmd/argus-server/main.go`:

```go
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gtese/argus/server/internal/config"
	"github.com/gtese/argus/server/internal/httpapi"
)

func main() {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           httpapi.NewHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("argus-server listening on %s", cfg.ListenAddr)
	log.Fatal(server.ListenAndServe())
}
```

- [ ] **Step 6: Run tests and smoke test**

Run: `go test ./...`

Run:

```bash
go run ./server/cmd/argus-server &
server_pid=$!
curl --fail --silent http://127.0.0.1:8080/healthz
kill "$server_pid"
```

Expected: all tests pass and curl returns the exact health JSON.

- [ ] **Step 7: Commit**

```bash
git add server
git commit -m "feat: serve minimal Argus control-plane health endpoint"
```

### Task 6: Continuous integration gate

**Files:**
- Create: `.github/workflows/ci.yml`
- Create: `README.md`

**Interfaces:**
- Consumes: Make targets from Task 1.
- Produces: GitHub Actions check named `ci` running the same gates required locally.

- [ ] **Step 1: Add the CI workflow**

Create `.github/workflows/ci.yml`:

```yaml
name: ci

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.24.x"
          cache: true
      - run: make check
      - run: make test
```

- [ ] **Step 2: Document local and remote workflow**

Create `README.md`:

```markdown
# Argus

Argus is a Rocky Linux 8 security monitoring and audit platform. Phase one is
monitor-only: it inventories sudo/root-equivalent accounts, host firewall
configuration and internal-repository patch status, observes user and egress
behavior, and inspects plaintext only after data enters an outbound path.

The approved design is in
[`docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md`](docs/superpowers/specs/2026-12-15-linux-security-management-platform-design.md).

## Local checks

```bash
make check
make test
```

The repository is a Go workspace. `contracts` contains the versioned event
protocol. `server` contains the control plane. Future plans add the Rocky
client, web console, PostgreSQL store, packaging, and deployment automation.

Do not use real `/eda/apps`, `/eda/workspace`, or `/nas_cifs/pdk/` paths in
development, tests, fixtures, or scans.
```

- [ ] **Step 3: Run the complete local gate**

Run: `make check && make test`

Expected: both targets pass.

- [ ] **Step 4: Commit and push**

```bash
git add .github/workflows/ci.yml README.md
git commit -m "ci: enforce Argus foundation checks"
git push
```

## Plan self-review

- Spec coverage in this plan: repository boundary, event schema, redaction rule, destination/content visibility fields, clock trust, event IDs, chain hashes, safe server binding, health endpoint, and CI. Database, OIDC, mTLS, collectors, content engine, UI, packaging, scan/deployment, backup, and end-to-end Rocky tests are intentionally separate plans because they are independently testable subsystems.
- Placeholder scan: no implementation step delegates unspecified behavior.
- Interface consistency: all event field names match `contracts/v1/types.go`; health uses `v1.SchemaVersion`.
