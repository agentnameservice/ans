package sqlite

import (
	"context"
	"fmt"
	"time"

	"github.com/agentnameservice/ans/internal/port"
)

const feedDefaultLimit = 100

// FeedStore reads the acknowledged log IDs and joins their original outbox payloads.
type FeedStore struct {
	db        *DB
	retention time.Duration
	clock     func() time.Time
}

// NewFeedStore constructs a FeedStore. retention bounds how far back
// the feed serves, anchored on the publication of each entry.
// Rows older than now-retention are excluded. A non-positive retention
// is treated as "no lower bound" (serve everything delivered), which is
// only sensible for tests — production wires a real window from config.
func NewFeedStore(db *DB, retention time.Duration) *FeedStore {
	return &FeedStore{db: db, retention: retention, clock: time.Now}
}

// Resolve the cursor and read its page in the same snapshot. Only an
// absent or aged-out cursor needs to locate the first retained position.
const feedPageQuery = `
        SELECT f.log_id, o.event_type, o.agent_id, o.payload_json,
               COALESCE(r.ans_name, ''), COALESCE(r.agent_host, ''),
               COALESCE(r.version, ''), COALESCE(r.display_name, ''),
               COALESCE(r.description, ''),
               COALESCE(e.endpoints, '')
        FROM agent_feed f
        JOIN outbox_events o ON o.id = f.outbox_id
        LEFT JOIN agent_registrations r ON r.agent_id = o.agent_id
        LEFT JOIN agent_endpoints e ON e.agent_id = o.agent_id
        WHERE f.published_at_ms >= ?1
          AND f.position >= COALESCE(
              (SELECT position + 1 FROM agent_feed WHERE log_id = ?2 AND published_at_ms >= ?1),
              (SELECT MIN(position) FROM agent_feed INDEXED BY idx_agent_feed_retention WHERE published_at_ms >= ?1)
          )
        ORDER BY f.position LIMIT ?3`

// ReadFeed returns acknowledged events in publication order. An unknown
// or expired log ID starts a new page at the oldest retained position.
func (s *FeedStore) ReadFeed(ctx context.Context, q port.FeedQuery) ([]port.FeedRow, error) {
	// The OSS RA has no provider concept. A provider-scoped request
	// therefore matches nothing — return an empty page rather than
	// ignoring the filter (which would silently widen the result).
	if q.ProviderFilter != "" {
		return []port.FeedRow{}, nil
	}

	limit := q.Limit
	if limit <= 0 {
		limit = feedDefaultLimit
	}

	rows, err := s.db.db.QueryContext(ctx, feedPageQuery, s.retentionFloorMs(), q.AfterLogID, limit)
	if err != nil {
		return nil, mapSQLErr(err)
	}
	defer rows.Close()

	out := make([]port.FeedRow, 0, limit)
	for rows.Next() {
		var fr port.FeedRow
		var payload, endpoints string
		if scanErr := rows.Scan(
			&fr.LogID, &fr.EventType, &fr.AgentID, &payload,
			&fr.RegAnsName, &fr.RegAgentHost, &fr.RegVersion,
			&fr.RegDisplayName, &fr.RegDescription, &endpoints,
		); scanErr != nil {
			return nil, fmt.Errorf("sqlite/feed: scan row: %w", scanErr)
		}
		fr.PayloadJSON = []byte(payload)
		if endpoints != "" {
			fr.EndpointsJSON = []byte(endpoints)
		}
		out = append(out, fr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite/feed: iterate rows: %w", err)
	}
	return out, nil
}

// retentionFloorMs is the epoch-ms lower bound for the retention
// window. When retention is non-positive there is no lower bound
// (return 0 so the >= comparison always passes).
func (s *FeedStore) retentionFloorMs() int64 {
	if s.retention <= 0 {
		return 0
	}
	return s.clock().Add(-s.retention).UnixMilli()
}
