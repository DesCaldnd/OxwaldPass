package pulse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	ScopeGlobal = "GLOBAL"
	ScopeApp    = "APP"
	ScopeUser   = "USER"

	GlobalScopeID   = "global"
	WildcardScopeID = "*"
)

// ZeroGroupID matches the default sentinel UUID in pulse_daily_agg.group_id.
var ZeroGroupID = uuid.Nil

// EventRecord represents a persisted row in pulse_events.
type EventRecord struct {
	EventID      uuid.UUID
	UserID       uuid.UUID
	AppID        string
	DeviceID     *uuid.UUID
	GroupID      *uuid.UUID
	MetricKey    string
	Kind         string // COUNTER, GAUGE, DURATION, LABEL
	NumValue     float64
	StrValue     string
	Tags         map[string]string
	PayloadBytes int
	OccurredAt   time.Time
	IngestedAt   time.Time
}

// DailyAggRecord represents a row in pulse_daily_agg.
type DailyAggRecord struct {
	Day       time.Time // truncated to UTC midnight (YYYY-MM-DD)
	UserID    uuid.UUID
	AppID     string
	MetricKey string
	GroupID   uuid.UUID // ZeroGroupID when ungrouped
	SumVal    float64
	CountVal  int64
	MinVal    float64
	MaxVal    float64
	TopLabels map[string]int64
}

// QuotaConfig represents a row in pulse_quotas.
type QuotaConfig struct {
	ScopeType string
	ScopeID   string
	MaxBytes  int64
	UpdatedAt time.Time
}

// ScopeUsage represents raw pulse_events byte usage for a scope ID.
type ScopeUsage struct {
	ScopeID   string
	UsedBytes int64
}

// AggQueryFilter filters pulse_daily_agg queries.
type AggQueryFilter struct {
	UserID     uuid.UUID
	AppID      string
	GroupID    *uuid.UUID
	From       time.Time
	To         time.Time
	MetricKeys []string
}

// TimeSeriesFilter filters pulse_events time-series queries.
type TimeSeriesFilter struct {
	UserID     uuid.UUID
	AppID      string
	GroupID    *uuid.UUID
	MetricKey  string
	Bucket     string // hour, day, week, month
	From       time.Time
	To         time.Time
	TagFilters map[string]string
}

// TimeSeriesBucket represents a single aggregated time bucket.
type TimeSeriesBucket struct {
	BucketStart time.Time
	Value       float64
	Count       uint64
}

// IngestResult holds per-batch ingestion counts.
type IngestResult struct {
	Accepted     uint32
	Deduplicated uint32
}

// Store abstracts persistence for Pulse ingestion, queries, and quota pruning.
type Store interface {
	// IngestEvents inserts raw events (deduplicating on event_id) and incrementally
	// updates pulse_daily_agg for each newly accepted event.
	IngestEvents(ctx context.Context, events []EventRecord) (IngestResult, error)

	// QueryDailyAggs returns pulse_daily_agg rows matching the filter.
	QueryDailyAggs(ctx context.Context, filter AggQueryFilter) ([]DailyAggRecord, error)

	// QueryRawTimeSeries aggregates raw pulse_events into time buckets (used for hourly
	// buckets or tag-filtered queries).
	QueryRawTimeSeries(ctx context.Context, filter TimeSeriesFilter) ([]TimeSeriesBucket, string, error)

	// GetMetricKinds returns the most recent DB kind (COUNTER/GAUGE/DURATION/LABEL)
	// known for each (app_id, metric_key) pair for a user.
	GetMetricKinds(ctx context.Context, userID uuid.UUID, appID string) (map[string]string, error)

	// Quota configuration CRUD (live updates without restart).
	ListQuotas(ctx context.Context) ([]QuotaConfig, error)
	UpsertQuota(ctx context.Context, scopeType, scopeID string, maxBytes int64) error

	// Usage inspection for 3-level quota enforcement and GetStorageUsage.
	GetGlobalUsageBytes(ctx context.Context) (int64, error)
	ListAppUsageBytes(ctx context.Context, appIDFilter string) ([]ScopeUsage, error)
	ListUserUsageBytes(ctx context.Context) ([]ScopeUsage, error)
	GetUserUsageBytes(ctx context.Context, userID uuid.UUID) (int64, error)

	// PruneScope ensures the oldest raw events in the given scope are represented in
	// pulse_daily_agg and deletes them (ORDER BY occurred_at ASC) until remaining usage
	// is strictly below targetBytes. Returns number of deleted rows and freed bytes.
	PruneScope(ctx context.Context, scopeType, scopeID string, targetBytes int64) (deleted int64, freedBytes int64, err error)
}

// PGStore is the PostgreSQL implementation of Store.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore creates a PostgreSQL-backed Pulse Store.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

func (s *PGStore) IngestEvents(ctx context.Context, events []EventRecord) (IngestResult, error) {
	if len(events) == 0 {
		return IngestResult{}, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return IngestResult{}, fmt.Errorf("pulse: begin ingest tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const insertEventSQL = `
INSERT INTO pulse_events (
	event_id, user_id, app_id, device_id, group_id,
	metric_key, kind, num_value, str_value, tags_json,
	payload_bytes, occurred_at
) VALUES (
	$1, $2, $3, $4, $5,
	$6, $7, $8, $9, $10::jsonb,
	$11, $12
) ON CONFLICT (event_id) DO NOTHING`

	const upsertAggSQL = `
INSERT INTO pulse_daily_agg (
	day, user_id, app_id, metric_key, group_id,
	sum_val, count_val, min_val, max_val, top_labels_json
) VALUES (
	$1, $2, $3, $4, $5,
	$6, 1, $6, $6, $7::jsonb
)
ON CONFLICT (day, user_id, app_id, metric_key, group_id) DO UPDATE SET
	sum_val   = pulse_daily_agg.sum_val + EXCLUDED.sum_val,
	count_val = pulse_daily_agg.count_val + 1,
	min_val   = LEAST(pulse_daily_agg.min_val, EXCLUDED.min_val),
	max_val   = GREATEST(pulse_daily_agg.max_val, EXCLUDED.max_val),
	top_labels_json = CASE
		WHEN $8 = '' THEN pulse_daily_agg.top_labels_json
		ELSE jsonb_set(
			pulse_daily_agg.top_labels_json,
			ARRAY[$8],
			to_jsonb(COALESCE((pulse_daily_agg.top_labels_json->>$8)::bigint, 0) + 1),
			true
		)
	END`

	var res IngestResult
	for _, ev := range events {
		tagsBytes, err := json.Marshal(ev.Tags)
		if err != nil || ev.Tags == nil {
			tagsBytes = []byte("{}")
		}
		tag, err := tx.Exec(ctx, insertEventSQL,
			ev.EventID, ev.UserID, ev.AppID, ev.DeviceID, ev.GroupID,
			ev.MetricKey, ev.Kind, ev.NumValue, ev.StrValue, string(tagsBytes),
			ev.PayloadBytes, ev.OccurredAt.UTC(),
		)
		if err != nil {
			return IngestResult{}, fmt.Errorf("pulse: insert event %s: %w", ev.EventID, err)
		}
		if tag.RowsAffected() == 0 {
			res.Deduplicated++
			continue
		}
		res.Accepted++

		day := ev.OccurredAt.UTC().Truncate(24 * time.Hour)
		groupID := ZeroGroupID
		if ev.GroupID != nil {
			groupID = *ev.GroupID
		}
		labelInit := "{}"
		if ev.StrValue != "" {
			b, err := json.Marshal(map[string]int64{ev.StrValue: 1})
			if err == nil {
				labelInit = string(b)
			}
		}
		if _, err := tx.Exec(ctx, upsertAggSQL,
			day, ev.UserID, ev.AppID, ev.MetricKey, groupID,
			ev.NumValue, labelInit, ev.StrValue,
		); err != nil {
			return IngestResult{}, fmt.Errorf("pulse: upsert daily agg for %s: %w", ev.EventID, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return IngestResult{}, fmt.Errorf("pulse: commit ingest tx: %w", err)
	}
	return res, nil
}

func (s *PGStore) QueryDailyAggs(ctx context.Context, filter AggQueryFilter) ([]DailyAggRecord, error) {
	var conds []string
	var args []any
	argIdx := 1

	if filter.GroupID != nil && *filter.GroupID != uuid.Nil {
		conds = append(conds, fmt.Sprintf("group_id = $%d", argIdx))
		args = append(args, *filter.GroupID)
		argIdx++
	} else {
		conds = append(conds, fmt.Sprintf("user_id = $%d", argIdx))
		args = append(args, filter.UserID)
		argIdx++
	}

	if filter.AppID != "" {
		conds = append(conds, fmt.Sprintf("app_id = $%d", argIdx))
		args = append(args, filter.AppID)
		argIdx++
	}
	if !filter.From.IsZero() {
		conds = append(conds, fmt.Sprintf("day >= $%d", argIdx))
		args = append(args, filter.From.UTC().Truncate(24*time.Hour))
		argIdx++
	}
	if !filter.To.IsZero() {
		conds = append(conds, fmt.Sprintf("day <= $%d", argIdx))
		args = append(args, filter.To.UTC().Truncate(24*time.Hour))
		argIdx++
	}
	if len(filter.MetricKeys) > 0 {
		conds = append(conds, fmt.Sprintf("metric_key = ANY($%d)", argIdx))
		args = append(args, filter.MetricKeys)
		argIdx++
	}

	query := `
SELECT day, user_id, app_id, metric_key, group_id, sum_val, count_val, min_val, max_val, top_labels_json
FROM pulse_daily_agg
WHERE ` + strings.Join(conds, " AND ") + `
ORDER BY day ASC, app_id ASC, metric_key ASC`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("pulse: query daily aggs: %w", err)
	}
	defer rows.Close()

	var out []DailyAggRecord
	for rows.Next() {
		var rec DailyAggRecord
		var labelsRaw []byte
		if err := rows.Scan(
			&rec.Day, &rec.UserID, &rec.AppID, &rec.MetricKey, &rec.GroupID,
			&rec.SumVal, &rec.CountVal, &rec.MinVal, &rec.MaxVal, &labelsRaw,
		); err != nil {
			return nil, fmt.Errorf("pulse: scan daily agg: %w", err)
		}
		rec.TopLabels = make(map[string]int64)
		if len(labelsRaw) > 0 {
			_ = json.Unmarshal(labelsRaw, &rec.TopLabels)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *PGStore) QueryRawTimeSeries(ctx context.Context, filter TimeSeriesFilter) ([]TimeSeriesBucket, string, error) {
	truncUnit := "day"
	switch filter.Bucket {
	case "hour", "day", "week", "month":
		truncUnit = filter.Bucket
	}

	var conds []string
	var args []any
	argIdx := 1

	if filter.GroupID != nil && *filter.GroupID != uuid.Nil {
		conds = append(conds, fmt.Sprintf("group_id = $%d", argIdx))
		args = append(args, *filter.GroupID)
		argIdx++
	} else {
		conds = append(conds, fmt.Sprintf("user_id = $%d", argIdx))
		args = append(args, filter.UserID)
		argIdx++
	}
	if filter.AppID != "" {
		conds = append(conds, fmt.Sprintf("app_id = $%d", argIdx))
		args = append(args, filter.AppID)
		argIdx++
	}
	if filter.MetricKey != "" {
		conds = append(conds, fmt.Sprintf("metric_key = $%d", argIdx))
		args = append(args, filter.MetricKey)
		argIdx++
	}
	if !filter.From.IsZero() {
		conds = append(conds, fmt.Sprintf("occurred_at >= $%d", argIdx))
		args = append(args, filter.From.UTC())
		argIdx++
	}
	if !filter.To.IsZero() {
		conds = append(conds, fmt.Sprintf("occurred_at <= $%d", argIdx))
		args = append(args, filter.To.UTC())
		argIdx++
	}
	if len(filter.TagFilters) > 0 {
		tagsJSON, err := json.Marshal(filter.TagFilters)
		if err != nil {
			return nil, "", fmt.Errorf("pulse: marshal tag filters: %w", err)
		}
		conds = append(conds, fmt.Sprintf("tags_json @> $%d::jsonb", argIdx))
		args = append(args, string(tagsJSON))
		argIdx++
	}

	query := fmt.Sprintf(`
SELECT date_trunc('%s', occurred_at AT TIME ZONE 'UTC') AS bucket_start,
       COALESCE(SUM(num_value), 0) AS val,
       COUNT(*) AS cnt,
       MAX(kind) AS kind
FROM pulse_events
WHERE %s
GROUP BY bucket_start
ORDER BY bucket_start ASC`, truncUnit, strings.Join(conds, " AND "))

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, "", fmt.Errorf("pulse: query raw time series: %w", err)
	}
	defer rows.Close()

	var buckets []TimeSeriesBucket
	var kind string
	for rows.Next() {
		var b TimeSeriesBucket
		var cnt int64
		var k string
		if err := rows.Scan(&b.BucketStart, &b.Value, &cnt, &k); err != nil {
			return nil, "", fmt.Errorf("pulse: scan time series bucket: %w", err)
		}
		b.BucketStart = b.BucketStart.UTC()
		b.Count = uint64(cnt)
		if k != "" {
			kind = k
		}
		buckets = append(buckets, b)
	}
	return buckets, kind, rows.Err()
}

func (s *PGStore) GetMetricKinds(ctx context.Context, userID uuid.UUID, appID string) (map[string]string, error) {
	query := `
SELECT DISTINCT ON (app_id, metric_key) app_id, metric_key, kind
FROM pulse_events
WHERE user_id = $1`
	args := []any{userID}
	if appID != "" {
		query += " AND app_id = $2"
		args = append(args, appID)
	}
	query += " ORDER BY app_id, metric_key, occurred_at DESC"

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("pulse: query metric kinds: %w", err)
	}
	defer rows.Close()

	out := make(map[string]string)
	for rows.Next() {
		var a, m, k string
		if err := rows.Scan(&a, &m, &k); err != nil {
			return nil, err
		}
		out[a+"\x00"+m] = k
	}
	return out, rows.Err()
}

func (s *PGStore) ListQuotas(ctx context.Context) ([]QuotaConfig, error) {
	rows, err := s.pool.Query(ctx, `
SELECT scope_type, scope_id, max_bytes, updated_at
FROM pulse_quotas
ORDER BY scope_type ASC, scope_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("pulse: list quotas: %w", err)
	}
	defer rows.Close()

	var out []QuotaConfig
	for rows.Next() {
		var q QuotaConfig
		if err := rows.Scan(&q.ScopeType, &q.ScopeID, &q.MaxBytes, &q.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

func (s *PGStore) UpsertQuota(ctx context.Context, scopeType, scopeID string, maxBytes int64) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO pulse_quotas (scope_type, scope_id, max_bytes, updated_at)
VALUES ($1, $2, $3, NOW())
ON CONFLICT (scope_type, scope_id) DO UPDATE SET
	max_bytes  = EXCLUDED.max_bytes,
	updated_at = NOW()`,
		scopeType, scopeID, maxBytes,
	)
	if err != nil {
		return fmt.Errorf("pulse: upsert quota: %w", err)
	}
	return nil
}

func (s *PGStore) GetGlobalUsageBytes(ctx context.Context) (int64, error) {
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(SUM(payload_bytes), 0) FROM pulse_events`).Scan(&total); err != nil {
		return 0, fmt.Errorf("pulse: get global usage: %w", err)
	}
	return total, nil
}

func (s *PGStore) ListAppUsageBytes(ctx context.Context, appIDFilter string) ([]ScopeUsage, error) {
	query := `SELECT app_id, COALESCE(SUM(payload_bytes), 0) FROM pulse_events`
	var args []any
	if appIDFilter != "" {
		query += ` WHERE app_id = $1`
		args = append(args, appIDFilter)
	}
	query += ` GROUP BY app_id ORDER BY app_id ASC`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("pulse: list app usage: %w", err)
	}
	defer rows.Close()

	var out []ScopeUsage
	for rows.Next() {
		var u ScopeUsage
		if err := rows.Scan(&u.ScopeID, &u.UsedBytes); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *PGStore) ListUserUsageBytes(ctx context.Context) ([]ScopeUsage, error) {
	rows, err := s.pool.Query(ctx, `
SELECT user_id::text, COALESCE(SUM(payload_bytes), 0)
FROM pulse_events
GROUP BY user_id
ORDER BY user_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("pulse: list user usage: %w", err)
	}
	defer rows.Close()

	var out []ScopeUsage
	for rows.Next() {
		var u ScopeUsage
		if err := rows.Scan(&u.ScopeID, &u.UsedBytes); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *PGStore) GetUserUsageBytes(ctx context.Context, userID uuid.UUID) (int64, error) {
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(SUM(payload_bytes), 0) FROM pulse_events WHERE user_id = $1`, userID).Scan(&total); err != nil {
		return 0, fmt.Errorf("pulse: get user usage: %w", err)
	}
	return total, nil
}

func (s *PGStore) PruneScope(ctx context.Context, scopeType, scopeID string, targetBytes int64) (int64, int64, error) {
	if targetBytes < 0 {
		targetBytes = 0
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("pulse: begin prune tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var whereClause string
	var args []any
	switch scopeType {
	case ScopeUser:
		uid, err := uuid.Parse(scopeID)
		if err != nil {
			return 0, 0, fmt.Errorf("pulse: invalid user scope id %q: %w", scopeID, err)
		}
		whereClause = "WHERE user_id = $1"
		args = append(args, uid)
	case ScopeApp:
		whereClause = "WHERE app_id = $1"
		args = append(args, scopeID)
	case ScopeGlobal:
		whereClause = ""
	default:
		return 0, 0, fmt.Errorf("pulse: unknown scope type %q", scopeType)
	}

	var currentBytes int64
	if err := tx.QueryRow(ctx, "SELECT COALESCE(SUM(payload_bytes), 0) FROM pulse_events "+whereClause, args...).Scan(&currentBytes); err != nil {
		return 0, 0, fmt.Errorf("pulse: query current bytes for prune: %w", err)
	}
	if currentBytes < targetBytes {
		return 0, 0, nil
	}

	// Select oldest events in ASC occurred_at order until removing them drops usage strictly below targetBytes.
	rows, err := tx.Query(ctx, `
SELECT event_id, user_id, app_id, group_id, metric_key, num_value, str_value, payload_bytes, occurred_at
FROM pulse_events `+whereClause+`
ORDER BY occurred_at ASC, event_id ASC`, args...)
	if err != nil {
		return 0, 0, fmt.Errorf("pulse: query oldest events for prune: %w", err)
	}

	type pruneCandidate struct {
		eventID      uuid.UUID
		userID       uuid.UUID
		appID        string
		groupID      uuid.UUID
		metricKey    string
		numValue     float64
		strValue     string
		payloadBytes int
		occurredAt   time.Time
	}

	var toDelete []pruneCandidate
	var freed int64
	remaining := currentBytes
	for rows.Next() {
		if remaining < targetBytes {
			break
		}
		var c pruneCandidate
		var gid *uuid.UUID
		if err := rows.Scan(&c.eventID, &c.userID, &c.appID, &gid, &c.metricKey, &c.numValue, &c.strValue, &c.payloadBytes, &c.occurredAt); err != nil {
			rows.Close()
			return 0, 0, fmt.Errorf("pulse: scan prune candidate: %w", err)
		}
		if gid != nil {
			c.groupID = *gid
		} else {
			c.groupID = ZeroGroupID
		}
		toDelete = append(toDelete, c)
		remaining -= int64(c.payloadBytes)
		freed += int64(c.payloadBytes)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()

	if len(toDelete) == 0 {
		return 0, 0, nil
	}

	// Ensure daily aggregates exist for every (day, user_id, app_id, metric_key, group_id)
	// represented in toDelete without double-counting already-aggregated rows.
	type aggKey struct {
		day       time.Time
		userID    uuid.UUID
		appID     string
		metricKey string
		groupID   uuid.UUID
	}
	aggBuckets := make(map[aggKey]*DailyAggRecord)
	ids := make([]uuid.UUID, 0, len(toDelete))
	for _, c := range toDelete {
		ids = append(ids, c.eventID)
		k := aggKey{
			day:       c.occurredAt.UTC().Truncate(24 * time.Hour),
			userID:    c.userID,
			appID:     c.appID,
			metricKey: c.metricKey,
			groupID:   c.groupID,
		}
		b, ok := aggBuckets[k]
		if !ok {
			b = &DailyAggRecord{
				Day:       k.day,
				UserID:    k.userID,
				AppID:     k.appID,
				MetricKey: k.metricKey,
				GroupID:   k.groupID,
				MinVal:    c.numValue,
				MaxVal:    c.numValue,
				TopLabels: make(map[string]int64),
			}
			aggBuckets[k] = b
		}
		b.SumVal += c.numValue
		b.CountVal++
		if c.numValue < b.MinVal {
			b.MinVal = c.numValue
		}
		if c.numValue > b.MaxVal {
			b.MaxVal = c.numValue
		}
		if c.strValue != "" {
			b.TopLabels[c.strValue]++
		}
	}

	// ON CONFLICT DO NOTHING guarantees already-incremented daily aggregates are preserved
	// without double-counting, while any unaggregated raw events are captured before deletion.
	const ensureAggSQL = `
INSERT INTO pulse_daily_agg (
	day, user_id, app_id, metric_key, group_id,
	sum_val, count_val, min_val, max_val, top_labels_json
) VALUES (
	$1, $2, $3, $4, $5,
	$6, $7, $8, $9, $10::jsonb
) ON CONFLICT (day, user_id, app_id, metric_key, group_id) DO NOTHING`

	for _, b := range aggBuckets {
		labelsBytes, _ := json.Marshal(b.TopLabels)
		if len(labelsBytes) == 0 {
			labelsBytes = []byte("{}")
		}
		if _, err := tx.Exec(ctx, ensureAggSQL,
			b.Day, b.UserID, b.AppID, b.MetricKey, b.GroupID,
			b.SumVal, b.CountVal, b.MinVal, b.MaxVal, string(labelsBytes),
		); err != nil {
			return 0, 0, fmt.Errorf("pulse: ensure daily agg before prune: %w", err)
		}
	}

	tag, err := tx.Exec(ctx, `DELETE FROM pulse_events WHERE event_id = ANY($1)`, ids)
	if err != nil {
		return 0, 0, fmt.Errorf("pulse: delete pruned events: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, 0, fmt.Errorf("pulse: commit prune tx: %w", err)
	}
	return tag.RowsAffected(), freed, nil
}

// Helper to pick the top label deterministically (highest count, tie-break alphabetically).
func pickTopLabel(labels map[string]int64) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var best string
	var bestCount int64 = -1
	for _, k := range keys {
		if labels[k] > bestCount {
			best = k
			bestCount = labels[k]
		}
	}
	return best
}

// Ensure pgx.ErrNoRows import is used if needed in future queries.
var _ = errors.Is
var _ = pgx.ErrNoRows
