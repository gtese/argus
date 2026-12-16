package store

import (
	"context"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"
)

func canonicalIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return addr.Unmap().String(), true
}

func (m *MemoryStore) ListIPIntelligence(_ context.Context, ips []string) ([]IPIntelligence, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]IPIntelligence, 0, len(ips))
	for _, raw := range ips {
		ip, ok := canonicalIP(raw)
		if !ok {
			continue
		}
		if cached, exists := m.ipIntelligence[ip]; exists {
			out = append(out, cached)
		}
	}
	return out, nil
}

func (m *MemoryStore) SaveIPIntelligence(_ context.Context, record IPIntelligence) error {
	ip, ok := canonicalIP(record.IP)
	if !ok {
		return ErrInvalidEvidence
	}
	record.IP = ip
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.ipIntelligence[ip]; !exists {
		m.ipIntelligence[ip] = record
	}
	return nil
}

func (s *Postgres) ListIPIntelligence(ctx context.Context, ips []string) ([]IPIntelligence, error) {
	if len(ips) == 0 {
		return []IPIntelligence{}, nil
	}
	normalized := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		ip, ok := canonicalIP(raw)
		if !ok {
			continue
		}
		if _, exists := seen[ip]; exists {
			continue
		}
		seen[ip] = struct{}{}
		normalized = append(normalized, ip)
	}
	if len(normalized) == 0 {
		return []IPIntelligence{}, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT host(ip), status, country_code, country, region, city, timezone,
		       asn, as_org, isp, provider, queried_at
		FROM ip_intelligence
		WHERE ip = ANY($1::inet[])
		ORDER BY host(ip)`, normalized)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]IPIntelligence, 0, len(normalized))
	for rows.Next() {
		var record IPIntelligence
		if err := rows.Scan(
			&record.IP, &record.Status, &record.CountryCode, &record.Country,
			&record.Region, &record.City, &record.Timezone, &record.ASN,
			&record.ASOrg, &record.ISP, &record.Provider, &record.QueriedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, record)
	}
	if err := rows.Err(); err != nil && err != pgx.ErrNoRows {
		return nil, err
	}
	return out, nil
}

func (s *Postgres) SaveIPIntelligence(ctx context.Context, record IPIntelligence) error {
	ip, ok := canonicalIP(record.IP)
	if !ok {
		return ErrInvalidEvidence
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO ip_intelligence(
			ip, status, country_code, country, region, city, timezone,
			asn, as_org, isp, provider, queried_at
		) VALUES ($1::inet, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (ip) DO NOTHING`,
		ip, record.Status, record.CountryCode, record.Country, record.Region,
		record.City, record.Timezone, record.ASN, record.ASOrg, record.ISP,
		record.Provider, record.QueriedAt,
	)
	return err
}
