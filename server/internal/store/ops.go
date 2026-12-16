package store

import (
	"context"
	"sync"
	"time"
)

type ScanHost struct {
	RunID                 string    `json:"run_id"`
	Address               string    `json:"address"`
	Reachable             bool      `json:"reachable"`
	OpenPorts             []int     `json:"open_ports"`
	SSHOpen               bool      `json:"ssh_open"`
	SSHHostKeyAlgorithm   string    `json:"ssh_host_key_algorithm,omitempty"`
	SSHHostKeyFingerprint string    `json:"ssh_host_key_fingerprint,omitempty"`
	SSHHostKeyPublic      string    `json:"-"`
	ObservedAt            time.Time `json:"observed_at"`
}

type ScanRun struct {
	ID          string     `json:"id"`
	ScopeCIDR   string     `json:"scope_cidr"`
	Status      string     `json:"status"`
	RequestedBy string     `json:"requested_by"`
	TotalHosts  int        `json:"total_hosts"`
	Completed   int        `json:"completed"`
	HostsUp     int        `json:"hosts_up"`
	Error       string     `json:"error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
}

type SavedCredential struct {
	ID               string     `json:"id"`
	Label            string     `json:"label"`
	Host             string     `json:"host"`
	Port             int        `json:"port"`
	Username         string     `json:"username"`
	AuthType         string     `json:"auth_type"`
	SudoMode         string     `json:"sudo_mode"`
	ReuseAllowed     bool       `json:"reuse_allowed"`
	SecretCiphertext []byte     `json:"-"`
	SecretNonce      []byte     `json:"-"`
	SudoCiphertext   []byte     `json:"-"`
	SudoNonce        []byte     `json:"-"`
	CreatedBy        string     `json:"created_by"`
	CreatedAt        time.Time  `json:"created_at"`
	RotatedAt        *time.Time `json:"rotated_at,omitempty"`
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
}

type DeploymentJob struct {
	ID                string     `json:"id"`
	Host              string     `json:"host"`
	Port              int        `json:"port"`
	Username          string     `json:"username"`
	AuthType          string     `json:"auth_type"`
	SudoMode          string     `json:"sudo_mode"`
	ExpectedHostKeyFP string     `json:"expected_host_key_fingerprint"`
	SavedCredentialID string     `json:"saved_credential_id,omitempty"`
	Status            string     `json:"status"`
	Phase             string     `json:"phase"`
	DeviceID          string     `json:"device_id,omitempty"`
	Error             string     `json:"error,omitempty"`
	CreatedBy         string     `json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	StartedAt         *time.Time `json:"started_at,omitempty"`
	FinishedAt        *time.Time `json:"finished_at,omitempty"`
}

type OpsStore interface {
	FailInterruptedOps(context.Context, time.Time) error
	CreateScanRun(context.Context, ScanRun) error
	UpdateScanRun(context.Context, ScanRun) error
	GetScanRun(context.Context, string) (ScanRun, error)
	ListScanRuns(context.Context, int) ([]ScanRun, error)
	AddScanHost(context.Context, ScanHost) error
	ListScanHosts(context.Context, string, int) ([]ScanHost, error)
	LatestScannedHost(context.Context, string) (ScanHost, error)
	CreateCredential(context.Context, SavedCredential) error
	GetCredential(context.Context, string) (SavedCredential, error)
	ListCredentials(context.Context, int) ([]SavedCredential, error)
	RotateCredential(context.Context, SavedCredential) error
	MarkCredentialUsed(context.Context, string, time.Time) error
	SetCredentialReuseAllowed(context.Context, string, bool, time.Time) (SavedCredential, error)
	DeleteCredential(context.Context, string) error
	CreateDeployment(context.Context, DeploymentJob) error
	UpdateDeployment(context.Context, DeploymentJob) error
	GetDeployment(context.Context, string) (DeploymentJob, error)
	ListDeployments(context.Context, int) ([]DeploymentJob, error)
}

// MemoryOps is a small in-memory implementation used by HTTP/unit tests.
type MemoryOps struct {
	mu          sync.Mutex
	runs        map[string]ScanRun
	runOrder    []string
	hosts       map[string][]ScanHost
	credentials map[string]SavedCredential
	jobs        map[string]DeploymentJob
	jobOrder    []string
}

func NewMemoryOps() *MemoryOps {
	return &MemoryOps{runs: map[string]ScanRun{}, hosts: map[string][]ScanHost{}, credentials: map[string]SavedCredential{}, jobs: map[string]DeploymentJob{}}
}

func (m *MemoryOps) FailInterruptedOps(_ context.Context, _ time.Time) error { return nil }

func (m *MemoryOps) CreateScanRun(_ context.Context, run ScanRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.runs[run.ID]; ok {
		return ErrConflict
	}
	m.runs[run.ID] = run
	m.runOrder = append(m.runOrder, run.ID)
	return nil
}
func (m *MemoryOps) UpdateScanRun(_ context.Context, run ScanRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.runs[run.ID]; !ok {
		return ErrNotFound
	}
	m.runs[run.ID] = run
	return nil
}
func (m *MemoryOps) GetScanRun(_ context.Context, id string) (ScanRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.runs[id]
	if !ok {
		return ScanRun{}, ErrNotFound
	}
	return v, nil
}
func (m *MemoryOps) ListScanRuns(_ context.Context, limit int) ([]ScanRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ScanRun, 0, minInt(limit, len(m.runOrder)))
	for i := len(m.runOrder) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, m.runs[m.runOrder[i]])
	}
	return out, nil
}
func (m *MemoryOps) AddScanHost(_ context.Context, host ScanHost) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hosts[host.RunID] = append(m.hosts[host.RunID], host)
	return nil
}
func (m *MemoryOps) ListScanHosts(_ context.Context, runID string, limit int) ([]ScanHost, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.hosts[runID]
	if len(list) > limit {
		list = list[len(list)-limit:]
	}
	return append([]ScanHost(nil), list...), nil
}
func (m *MemoryOps) LatestScannedHost(_ context.Context, address string) (ScanHost, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var best ScanHost
	found := false
	for _, list := range m.hosts {
		for _, h := range list {
			if h.Address == address && (!found || h.ObservedAt.After(best.ObservedAt)) {
				best, found = h, true
			}
		}
	}
	if !found {
		return ScanHost{}, ErrNotFound
	}
	return best, nil
}
func (m *MemoryOps) CreateCredential(_ context.Context, c SavedCredential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.credentials[c.ID]; ok {
		return ErrConflict
	}
	m.credentials[c.ID] = c
	return nil
}
func (m *MemoryOps) GetCredential(_ context.Context, id string) (SavedCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.credentials[id]
	if !ok {
		return SavedCredential{}, ErrNotFound
	}
	return c, nil
}
func (m *MemoryOps) ListCredentials(_ context.Context, limit int) ([]SavedCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SavedCredential, 0, len(m.credentials))
	for _, c := range m.credentials {
		if len(out) >= limit {
			break
		}
		out = append(out, c)
	}
	return out, nil
}
func (m *MemoryOps) RotateCredential(_ context.Context, c SavedCredential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.credentials[c.ID]; !ok {
		return ErrNotFound
	}
	m.credentials[c.ID] = c
	return nil
}
func (m *MemoryOps) MarkCredentialUsed(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.credentials[id]
	if !ok {
		return ErrNotFound
	}
	c.LastUsedAt = &at
	m.credentials[id] = c
	return nil
}

func (m *MemoryOps) SetCredentialReuseAllowed(_ context.Context, id string, allowed bool, _ time.Time) (SavedCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.credentials[id]
	if !ok {
		return SavedCredential{}, ErrNotFound
	}
	c.ReuseAllowed = allowed
	m.credentials[id] = c
	return c, nil
}
func (m *MemoryOps) DeleteCredential(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.credentials[id]; !ok {
		return ErrNotFound
	}
	delete(m.credentials, id)
	return nil
}
func (m *MemoryOps) CreateDeployment(_ context.Context, j DeploymentJob) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.jobs[j.ID]; ok {
		return ErrConflict
	}
	m.jobs[j.ID] = j
	m.jobOrder = append(m.jobOrder, j.ID)
	return nil
}
func (m *MemoryOps) UpdateDeployment(_ context.Context, j DeploymentJob) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.jobs[j.ID]; !ok {
		return ErrNotFound
	}
	m.jobs[j.ID] = j
	return nil
}
func (m *MemoryOps) GetDeployment(_ context.Context, id string) (DeploymentJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return DeploymentJob{}, ErrNotFound
	}
	return j, nil
}
func (m *MemoryOps) ListDeployments(_ context.Context, limit int) ([]DeploymentJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]DeploymentJob, 0, len(m.jobOrder))
	for i := len(m.jobOrder) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, m.jobs[m.jobOrder[i]])
	}
	return out, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
