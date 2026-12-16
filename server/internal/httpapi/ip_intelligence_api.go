package httpapi

import (
	"context"

	"github.com/gtese/argus/server/internal/ipintel"
	"github.com/gtese/argus/server/internal/store"
)

func (s *server) enrichAlertIPs(ctx context.Context, alerts []store.Alert) {
	if s.IPIntel == nil {
		return
	}
	ips := make([]string, 0, len(alerts))
	for index := range alerts {
		if _, eligible := ipintel.NormalizePublic(alerts[index].DestinationIP); eligible {
			ips = append(ips, alerts[index].DestinationIP)
		}
	}
	records := s.IPIntel.Enrich(ctx, ips)
	for index := range alerts {
		ip, eligible := ipintel.NormalizePublic(alerts[index].DestinationIP)
		if !eligible {
			continue
		}
		record, found := records[ip]
		if !found {
			continue
		}
		copy := record
		alerts[index].DestinationIPInfo = &copy
	}
}
