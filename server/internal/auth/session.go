package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

const CookieName = "argus_session"

type IssuedSession struct {
	CookieToken string
	TokenHash   string
	ExpiresAt   time.Time
}

type SessionCodec struct {
	secret []byte
	ttl    time.Duration
}

func NewSessionCodec(secret []byte, ttl time.Duration) (*SessionCodec, error) {
	if len(secret) < 32 {
		return nil, errors.New("session secret must be at least 32 bytes")
	}
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	return &SessionCodec{secret: append([]byte(nil), secret...), ttl: ttl}, nil
}

func (c *SessionCodec) Issue(now time.Time) (IssuedSession, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return IssuedSession{}, err
	}
	raw := base64.RawURLEncoding.EncodeToString(random)
	sig := c.sign(raw)
	sum := sha256.Sum256([]byte(raw))
	return IssuedSession{
		CookieToken: raw + "." + sig,
		TokenHash:   base64.RawURLEncoding.EncodeToString(sum[:]),
		ExpiresAt:   now.Add(c.ttl),
	}, nil
}

func (c *SessionCodec) Parse(cookie string) (string, error) {
	raw, sig, ok := strings.Cut(cookie, ".")
	if !ok || raw == "" || sig == "" || !hmac.Equal([]byte(sig), []byte(c.sign(raw))) {
		return "", errors.New("invalid session")
	}
	sum := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func (c *SessionCodec) sign(raw string) string {
	mac := hmac.New(sha256.New, c.secret)
	_, _ = mac.Write([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
