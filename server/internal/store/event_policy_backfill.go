package store

import (
	"context"
	"encoding/json"

	v1 "github.com/gtese/argus/contracts/v1"
	"github.com/gtese/argus/server/internal/eventpolicy"
	"github.com/jackc/pgx/v5"
)

// BackfillEventPolicy classifies events retained before provenance columns
// existed. New events are classified synchronously during signed ingestion.
func (s *Postgres) BackfillEventPolicy(ctx context.Context) error {
	const batchSize = 1000
	type pendingEvent struct {
		id          string
		raw         []byte
		destination string
	}
	for {
		rows, err := s.pool.Query(ctx, `
			SELECT event_id::text, event_json, classification
			FROM events
			WHERE security_relevance='unknown' OR security_relevance=''
			ORDER BY collected_at, event_id
			LIMIT $1`, batchSize)
		if err != nil {
			return err
		}
		batch := make([]pendingEvent, 0, batchSize)
		for rows.Next() {
			var item pendingEvent
			if err := rows.Scan(&item.id, &item.raw, &item.destination); err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(batch) == 0 {
			return nil
		}
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return err
		}
		updates := &pgx.Batch{}
		for _, item := range batch {
			var event v1.Event
			if err := json.Unmarshal(item.raw, &event); err != nil {
				// Keep a damaged historical row visible for investigation and,
				// importantly, do not prevent the control plane from starting.
				updates.Queue(`
					UPDATE events
					SET event_origin='system', actor_type='system', security_relevance='audit'
					WHERE event_id=$1::uuid`, item.id)
				continue
			}
			policy := eventpolicy.Classify(event, item.destination)
			updates.Queue(`
				UPDATE events
				SET event_origin=$2, actor_type=$3, security_relevance=$4
				WHERE event_id=$1::uuid`,
				item.id, policy.Origin, policy.ActorType, policy.SecurityRelevance)
		}
		results := tx.SendBatch(ctx, updates)
		for range len(batch) {
			if _, err := results.Exec(); err != nil {
				_ = tx.Rollback(ctx)
				return err
			}
		}
		if err := results.Close(); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
}
