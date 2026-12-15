package store

import (
	"context"
	"errors"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
)

var (
	ErrNotFound         = errors.New("not found")
	ErrTokenUnavailable = errors.New("enrollment token unavailable")
	ErrBatchConflict    = errors.New("event batch conflict")
	ErrChainMismatch    = errors.New("device chain mismatch")
)

type LocalAdmin struct {
	Username     string
	PasswordHash string
}

type Session struct {
	TokenHash string
	Username  string
	ExpiresAt time.Time
}

type Device struct {
	ID                     string     `json:"id"`
	Hostname               string     `json:"hostname"`
	IP                     string     `json:"ip"`
	AgentVersion           string     `json:"agent_version"`
	PublicKeyPEM           string     `json:"-"`
	CertificateFingerprint string     `json:"certificate_fingerprint"`
	EnrolledAt             time.Time  `json:"enrolled_at"`
	LastSeenAt             *time.Time `json:"last_seen_at"`
}

type EnrollmentToken struct {
	TokenHash string
	Label     string
	CreatedBy string
	ExpiresAt time.Time
	UsedAt    *time.Time
	DeviceID  *string
}

type EventRecord struct {
	Event      v1.Event  `json:"event"`
	ReceivedAt time.Time `json:"received_at"`
}

type AuditRecord struct {
	Actor      string
	Action     string
	Target     string
	Result     string
	OccurredAt time.Time
	Details    map[string]any
}

type AcceptResult struct {
	Inserted int
	Replayed bool
}

type Store interface {
	Ping(context.Context) error
	EnsureLocalAdmin(context.Context, LocalAdmin) error
	GetLocalAdmin(context.Context, string) (LocalAdmin, error)
	CreateSession(context.Context, Session) error
	GetSession(context.Context, string) (Session, error)
	DeleteSession(context.Context, string) error
	DeleteExpiredSessions(context.Context, time.Time) error
	CreateEnrollmentToken(context.Context, EnrollmentToken) error
	EnrollDevice(context.Context, string, Device, time.Time) (Device, error)
	GetDevice(context.Context, string) (Device, error)
	ListDevices(context.Context) ([]Device, error)
	AcceptBatch(context.Context, string, v1.Batch, time.Time) (AcceptResult, error)
	ListEvents(context.Context, string, int) ([]EventRecord, error)
	WriteAudit(context.Context, AuditRecord) error
}
