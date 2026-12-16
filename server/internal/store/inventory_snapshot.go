package store

import (
	"context"
	"encoding/json"
	"time"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/jackc/pgx/v5"
)

func inventorySnapshotKey(kind v1.EventKind) (string, bool) {
	switch kind {
	case v1.EventKindClientHeartbeat:
		return "heartbeat", true
	case v1.EventKindInventorySudo:
		return "sudo", true
	case v1.EventKindInventoryFW:
		return "firewall", true
	case v1.EventKindInventoryPatch:
		return "patch", true
	default:
		return "", false
	}
}

func cloneAttributes(attributes map[string]string) map[string]string {
	if attributes == nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(attributes))
	for key, value := range attributes {
		out[key] = value
	}
	return out
}

func cloneInventory(inventory map[string]map[string]string) map[string]map[string]string {
	if len(inventory) == 0 {
		return nil
	}
	out := make(map[string]map[string]string, len(inventory))
	for key, attributes := range inventory {
		out[key] = cloneAttributes(attributes)
	}
	return out
}

func upsertDeviceInventoryTx(
	ctx context.Context,
	tx pgx.Tx,
	deviceID string,
	event v1.Event,
	receivedAt time.Time,
) error {
	_, relevant := inventorySnapshotKey(event.Kind)
	if !relevant {
		return nil
	}
	attributes, err := json.Marshal(cloneAttributes(event.Attributes))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO device_inventory(
			device_id, kind, attributes, collected_at, received_at
		) VALUES ($1::uuid, $2, $3::jsonb, $4, $5)
		ON CONFLICT (device_id, kind) DO UPDATE SET
			attributes=EXCLUDED.attributes,
			collected_at=EXCLUDED.collected_at,
			received_at=EXCLUDED.received_at
		WHERE EXCLUDED.collected_at >= device_inventory.collected_at`,
		deviceID, string(event.Kind), string(attributes), event.CollectedAt, receivedAt)
	return err
}

func (s *Postgres) loadDeviceInventory(ctx context.Context, devices []Device) error {
	if len(devices) == 0 {
		return nil
	}
	index := make(map[string]int, len(devices))
	for position := range devices {
		index[devices[position].ID] = position
	}
	rows, err := s.pool.Query(ctx, `
		SELECT device_id::text, kind, attributes
		FROM device_inventory
		ORDER BY device_id, kind`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var deviceID, kind string
		var raw []byte
		if err := rows.Scan(&deviceID, &kind, &raw); err != nil {
			return err
		}
		position, exists := index[deviceID]
		if !exists {
			continue
		}
		key, relevant := inventorySnapshotKey(v1.EventKind(kind))
		if !relevant {
			continue
		}
		var attributes map[string]string
		if err := json.Unmarshal(raw, &attributes); err != nil {
			continue
		}
		if devices[position].Inventory == nil {
			devices[position].Inventory = make(map[string]map[string]string)
		}
		devices[position].Inventory[key] = attributes
	}
	return rows.Err()
}
