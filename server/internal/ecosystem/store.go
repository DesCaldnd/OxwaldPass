package ecosystem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	ecosystemv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/ecosystem/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const TierEcosystem = "ECOSYSTEM"

var (
	// ErrNotFound is returned when a requested ecosystem entity does not exist.
	ErrNotFound = errors.New("ecosystem: not found")
)

// Caller represents the authenticated principal invoking Ecosystem RPCs.
type Caller struct {
	UserID   uuid.UUID
	AppID    string
	DeviceID uuid.UUID
	Tier     string // ECOSYSTEM or EXTERNAL
	IsOwner  bool
}

type callerCtxKey struct{}

// WithCaller attaches an authenticated Caller to ctx.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerCtxKey{}, c)
}

// CallerFromContext extracts the authenticated Caller from ctx.
func CallerFromContext(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerCtxKey{}).(Caller)
	return c, ok
}

// CallerExtractor allows cmd/server to plug in a custom JWT/interceptor extractor.
type CallerExtractor func(ctx context.Context) (Caller, error)

func defaultCallerExtractor(ctx context.Context) (Caller, error) {
	c, ok := CallerFromContext(ctx)
	if !ok || c.UserID == uuid.Nil {
		return Caller{}, status.Error(codes.Unauthenticated, "missing authenticated caller")
	}
	return c, nil
}

func requireEcosystem(extract CallerExtractor, ctx context.Context) (Caller, error) {
	c, err := extract(ctx)
	if err != nil {
		return Caller{}, err
	}
	if !strings.EqualFold(c.Tier, TierEcosystem) {
		return Caller{}, status.Error(codes.PermissionDenied, "Ecosystem services are restricted to ECOSYSTEM tier apps")
	}
	return c, nil
}

// ActionButtonRecord is the JSON-persisted form of NotificationActionButton.
type ActionButtonRecord struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	TargetAppID string `json:"target_app_id"`
	ActionID    string `json:"action_id"`
	PayloadJSON string `json:"payload_json,omitempty"`
	DeepLink    string `json:"deep_link,omitempty"`
}

// NotificationRecord represents a persisted row in notifications.
type NotificationRecord struct {
	ID          uuid.UUID
	UserID      uuid.UUID
	AppID       string
	Title       string
	Body        string
	Priority    string // LOW, NORMAL, HIGH, CRITICAL
	Actions     []ActionButtonRecord
	DeepLink    string
	CollapseKey string
	ReadAt      *time.Time
	DeliveredAt *time.Time
	CreatedAt   time.Time
}

// ActivityCardRecord represents a persisted row in activity_cards.
type ActivityCardRecord struct {
	UserID       uuid.UUID
	AppID        string
	DeviceID     uuid.UUID
	Title        string
	Subtitle     string
	Progress     float32
	DeepLink     string
	ThumbnailURL string
	ExpiresAt    time.Time
	UpdatedAt    time.Time
}

// AutomationRuleRecord represents a persisted row in automation_rules.
type AutomationRuleRecord struct {
	ID                  uuid.UUID
	UserID              uuid.UUID
	Name                string
	SourceAppID         string
	EventType           string
	FilterExpr          string
	TargetAppID         string
	ActionID            string
	PayloadTemplateJSON string
	Enabled             bool
	CreatedAt           time.Time
}

// FileHandlerSpec mirrors oxwald.id.v1.FileHandler inside apps.manifest_json.
type FileHandlerSpec struct {
	Extensions []string `json:"extensions"`
	MimeTypes  []string `json:"mime_types"`
	ActionID   string   `json:"action_id"`
	Label      string   `json:"label"`
}

// AppManifestRecord holds the routing fields parsed from apps.manifest_json.
type AppManifestRecord struct {
	AppID          string            `json:"app_id"`
	Name           string            `json:"name"`
	AndroidPackage string            `json:"android_package"`
	URIScheme      string            `json:"uri_scheme"`
	FileHandlers   []FileHandlerSpec `json:"file_handlers"`
}

// NotifyStore abstracts persistence for NotifyService.
type NotifyStore interface {
	CreateNotification(ctx context.Context, rec NotificationRecord) (NotificationRecord, error)
	GetNotification(ctx context.Context, userID, notificationID uuid.UUID) (NotificationRecord, error)
	ListNotificationsSince(ctx context.Context, userID uuid.UUID, since time.Time, appIDs []string) ([]NotificationRecord, error)
	MarkNotificationsRead(ctx context.Context, userID uuid.UUID, ids []uuid.UUID) (uint32, error)
	ListUserNtfyTopics(ctx context.Context, userID uuid.UUID) ([]string, error)
	ListUserReleasePushSubscriptions(ctx context.Context, userID uuid.UUID, appID string) ([]ReleasePushSubscription, error)
	ClearReleasePushSubscription(ctx context.Context, subscription ReleasePushSubscription) error
}

// ActivityStore abstracts persistence for ActivityService.
type ActivityStore interface {
	UpsertActivityCard(ctx context.Context, rec ActivityCardRecord) (ActivityCardRecord, error)
	ClearActivityCard(ctx context.Context, userID uuid.UUID, appID string, deviceID uuid.UUID) (bool, error)
	ListActiveCards(ctx context.Context, userID uuid.UUID, appID string, now time.Time) ([]ActivityCardRecord, error)
}

// ActionStore abstracts persistence for ActionService.
type ActionStore interface {
	ListEnabledRulesForEvent(ctx context.Context, userID uuid.UUID, sourceAppID, eventType string) ([]AutomationRuleRecord, error)
	ListUserRules(ctx context.Context, userID uuid.UUID, sourceAppID string) ([]AutomationRuleRecord, error)
	UpsertRule(ctx context.Context, rec AutomationRuleRecord) (AutomationRuleRecord, error)
	ListAppManifests(ctx context.Context) ([]AppManifestRecord, error)
}

// PGStore implements NotifyStore, ActivityStore, and ActionStore backed by PostgreSQL.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore creates a PostgreSQL-backed Ecosystem store.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

type storedActionsEnvelope struct {
	Buttons  []ActionButtonRecord `json:"buttons,omitempty"`
	DeepLink string               `json:"deep_link,omitempty"`
}

func marshalActionsJSON(buttons []ActionButtonRecord, deepLink string) []byte {
	// Store as JSON array if no deep_link, or envelope object if deep_link is present;
	// unmarshalActionsJSON supports both formats transparently.
	if deepLink == "" {
		if len(buttons) == 0 {
			return []byte("[]")
		}
		b, err := json.Marshal(buttons)
		if err != nil {
			return []byte("[]")
		}
		return b
	}
	b, err := json.Marshal(storedActionsEnvelope{Buttons: buttons, DeepLink: deepLink})
	if err != nil {
		return []byte("[]")
	}
	return b
}

func unmarshalActionsJSON(raw []byte) ([]ActionButtonRecord, string) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "[]" || trimmed == "{}" {
		return nil, ""
	}
	if strings.HasPrefix(trimmed, "[") {
		var buttons []ActionButtonRecord
		_ = json.Unmarshal(raw, &buttons)
		return buttons, ""
	}
	var env storedActionsEnvelope
	_ = json.Unmarshal(raw, &env)
	return env.Buttons, env.DeepLink
}

func (s *PGStore) CreateNotification(ctx context.Context, rec NotificationRecord) (NotificationRecord, error) {
	actionsRaw := marshalActionsJSON(rec.Actions, rec.DeepLink)
	var out NotificationRecord
	var outActions []byte
	err := s.pool.QueryRow(ctx, `
INSERT INTO notifications (
	id, user_id, app_id, title, body, priority, actions_json, collapse_key, delivered_at
) VALUES (
	$1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9
)
RETURNING id, user_id, app_id, title, body, priority, actions_json, collapse_key, read_at, delivered_at, created_at`,
		rec.ID, rec.UserID, rec.AppID, rec.Title, rec.Body, rec.Priority, string(actionsRaw), rec.CollapseKey, rec.DeliveredAt,
	).Scan(&out.ID, &out.UserID, &out.AppID, &out.Title, &out.Body, &out.Priority, &outActions, &out.CollapseKey, &out.ReadAt, &out.DeliveredAt, &out.CreatedAt)
	if err != nil {
		return NotificationRecord{}, fmt.Errorf("ecosystem: insert notification: %w", err)
	}
	out.Actions, out.DeepLink = unmarshalActionsJSON(outActions)
	return out, nil
}

func (s *PGStore) GetNotification(ctx context.Context, userID, notificationID uuid.UUID) (NotificationRecord, error) {
	var out NotificationRecord
	var outActions []byte
	err := s.pool.QueryRow(ctx, `
SELECT id, user_id, app_id, title, body, priority, actions_json, collapse_key, read_at, delivered_at, created_at
FROM notifications
WHERE id = $1 AND user_id = $2`,
		notificationID, userID,
	).Scan(&out.ID, &out.UserID, &out.AppID, &out.Title, &out.Body, &out.Priority, &outActions, &out.CollapseKey, &out.ReadAt, &out.DeliveredAt, &out.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return NotificationRecord{}, ErrNotFound
		}
		return NotificationRecord{}, fmt.Errorf("ecosystem: get notification: %w", err)
	}
	out.Actions, out.DeepLink = unmarshalActionsJSON(outActions)
	return out, nil
}

func (s *PGStore) ListNotificationsSince(ctx context.Context, userID uuid.UUID, since time.Time, appIDs []string) ([]NotificationRecord, error) {
	query := `
SELECT id, user_id, app_id, title, body, priority, actions_json, collapse_key, read_at, delivered_at, created_at
FROM notifications
WHERE user_id = $1 AND created_at >= $2`
	args := []any{userID, since.UTC()}
	if len(appIDs) > 0 {
		query += ` AND app_id = ANY($3)`
		args = append(args, appIDs)
	}
	query += ` ORDER BY created_at ASC`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("ecosystem: list notifications: %w", err)
	}
	defer rows.Close()

	var out []NotificationRecord
	for rows.Next() {
		var rec NotificationRecord
		var outActions []byte
		if err := rows.Scan(&rec.ID, &rec.UserID, &rec.AppID, &rec.Title, &rec.Body, &rec.Priority, &outActions, &rec.CollapseKey, &rec.ReadAt, &rec.DeliveredAt, &rec.CreatedAt); err != nil {
			return nil, err
		}
		rec.Actions, rec.DeepLink = unmarshalActionsJSON(outActions)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *PGStore) MarkNotificationsRead(ctx context.Context, userID uuid.UUID, ids []uuid.UUID) (uint32, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `
UPDATE notifications
SET read_at = COALESCE(read_at, NOW())
WHERE user_id = $1 AND id = ANY($2) AND read_at IS NULL`,
		userID, ids,
	)
	if err != nil {
		return 0, fmt.Errorf("ecosystem: mark notifications read: %w", err)
	}
	return uint32(tag.RowsAffected()), nil
}

func (s *PGStore) ListUserNtfyTopics(ctx context.Context, userID uuid.UUID) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT ntfy_topic
FROM devices
WHERE user_id = $1 AND revoked_at IS NULL AND ntfy_topic <> ''`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("ecosystem: list user ntfy topics: %w", err)
	}
	defer rows.Close()

	var topics []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		topics = append(topics, t)
	}
	return topics, rows.Err()
}

func (s *PGStore) ListUserReleasePushSubscriptions(ctx context.Context, userID uuid.UUID, appID string) ([]ReleasePushSubscription, error) {
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT ON (s.release_fcm_token) s.id, s.release_fcm_token
FROM sessions s
JOIN devices d ON d.id = s.device_id AND d.user_id = s.user_id
JOIN users u ON u.id = s.user_id
WHERE s.user_id = $1 AND s.app_id = 'oxwald-pass' AND s.revoked_at IS NULL
  AND s.sliding_expires_at > NOW() AND s.release_fcm_token <> ''
  AND d.platform = 'ANDROID' AND d.revoked_at IS NULL AND u.disabled_at IS NULL
  AND EXISTS (
    SELECT 1 FROM sessions app_session
    WHERE app_session.user_id = s.user_id AND app_session.app_id = $2
      AND app_session.revoked_at IS NULL AND app_session.sliding_expires_at > NOW()
      AND (
        app_session.device_id = d.id
        OR (app_session.device_id IS NULL AND $2 = 'oxwald.ibook')
        -- Player and Pass use separate Android device keys, including on the same handset.
        OR ($2 = 'oxwald.player' AND EXISTS (
          SELECT 1 FROM devices player_device
          WHERE player_device.id = app_session.device_id AND player_device.user_id = app_session.user_id
            AND player_device.platform = 'ANDROID' AND player_device.revoked_at IS NULL
        ))
      )
  )
ORDER BY s.release_fcm_token, s.created_at DESC, s.id DESC`, userID, appID)
	if err != nil {
		return nil, fmt.Errorf("ecosystem: list release push topics: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ReleasePushSubscription])
}

// ClearReleasePushSubscription keeps a new token if it rotated while FCM was responding.
func (s *PGStore) ClearReleasePushSubscription(ctx context.Context, subscription ReleasePushSubscription) error {
	_, err := s.pool.Exec(ctx, `
UPDATE sessions SET release_fcm_token = ''
WHERE id = $1 AND release_fcm_token = $2`,
		subscription.SessionID, subscription.Token)
	return err
}

func (s *PGStore) UpsertActivityCard(ctx context.Context, rec ActivityCardRecord) (ActivityCardRecord, error) {
	var out ActivityCardRecord
	err := s.pool.QueryRow(ctx, `
INSERT INTO activity_cards (
	user_id, app_id, device_id, title, subtitle, progress, deep_link, expires_at, updated_at
) VALUES (
	$1, $2, $3, $4, $5, $6, $7, $8, NOW()
)
ON CONFLICT (user_id, app_id, device_id) DO UPDATE SET
	title      = EXCLUDED.title,
	subtitle   = EXCLUDED.subtitle,
	progress   = EXCLUDED.progress,
	deep_link  = EXCLUDED.deep_link,
	expires_at = EXCLUDED.expires_at,
	updated_at = NOW()
RETURNING user_id, app_id, device_id, title, subtitle, progress, deep_link, expires_at, updated_at`,
		rec.UserID, rec.AppID, rec.DeviceID, rec.Title, rec.Subtitle, rec.Progress, rec.DeepLink, rec.ExpiresAt.UTC(),
	).Scan(&out.UserID, &out.AppID, &out.DeviceID, &out.Title, &out.Subtitle, &out.Progress, &out.DeepLink, &out.ExpiresAt, &out.UpdatedAt)
	if err != nil {
		return ActivityCardRecord{}, fmt.Errorf("ecosystem: upsert activity card: %w", err)
	}
	out.ThumbnailURL = rec.ThumbnailURL
	return out, nil
}

func (s *PGStore) ClearActivityCard(ctx context.Context, userID uuid.UUID, appID string, deviceID uuid.UUID) (bool, error) {
	var query string
	var args []any
	if deviceID != uuid.Nil {
		query = `DELETE FROM activity_cards WHERE user_id = $1 AND app_id = $2 AND device_id = $3`
		args = []any{userID, appID, deviceID}
	} else {
		query = `DELETE FROM activity_cards WHERE user_id = $1 AND app_id = $2`
		args = []any{userID, appID}
	}
	tag, err := s.pool.Exec(ctx, query, args...)
	if err != nil {
		return false, fmt.Errorf("ecosystem: clear activity card: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

func (s *PGStore) ListActiveCards(ctx context.Context, userID uuid.UUID, appID string, now time.Time) ([]ActivityCardRecord, error) {
	query := `
SELECT user_id, app_id, device_id, title, subtitle, progress, deep_link, expires_at, updated_at
FROM activity_cards
WHERE user_id = $1 AND expires_at > $2`
	args := []any{userID, now.UTC()}
	if appID != "" {
		query += ` AND app_id = $3`
		args = append(args, appID)
	}
	query += ` ORDER BY updated_at DESC`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("ecosystem: list active cards: %w", err)
	}
	defer rows.Close()

	var out []ActivityCardRecord
	for rows.Next() {
		var c ActivityCardRecord
		if err := rows.Scan(&c.UserID, &c.AppID, &c.DeviceID, &c.Title, &c.Subtitle, &c.Progress, &c.DeepLink, &c.ExpiresAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type ruleMappingEnvelope struct {
	Name                string `json:"name,omitempty"`
	FilterExpr          string `json:"filter_expr,omitempty"`
	PayloadTemplateJSON string `json:"payload_template_json,omitempty"`
}

func marshalRuleMapping(rec AutomationRuleRecord) []byte {
	b, err := json.Marshal(ruleMappingEnvelope{
		Name:                rec.Name,
		FilterExpr:          rec.FilterExpr,
		PayloadTemplateJSON: rec.PayloadTemplateJSON,
	})
	if err != nil {
		return []byte("{}")
	}
	return b
}

func unmarshalRuleMapping(raw []byte, rec *AutomationRuleRecord) {
	if len(raw) == 0 {
		return
	}
	var env ruleMappingEnvelope
	if err := json.Unmarshal(raw, &env); err == nil {
		rec.Name = env.Name
		rec.FilterExpr = env.FilterExpr
		rec.PayloadTemplateJSON = env.PayloadTemplateJSON
	}
}

func (s *PGStore) ListEnabledRulesForEvent(ctx context.Context, userID uuid.UUID, sourceAppID, eventType string) ([]AutomationRuleRecord, error) {
	rows, err := s.pool.Query(ctx, `
SELECT id, user_id, source_app_id, event_type, target_app_id, action_id, mapping_json, enabled, created_at
FROM automation_rules
WHERE user_id = $1 AND source_app_id = $2 AND event_type = $3 AND enabled = TRUE
ORDER BY created_at ASC`,
		userID, sourceAppID, eventType,
	)
	if err != nil {
		return nil, fmt.Errorf("ecosystem: list enabled rules: %w", err)
	}
	defer rows.Close()

	var out []AutomationRuleRecord
	for rows.Next() {
		var r AutomationRuleRecord
		var mappingRaw []byte
		if err := rows.Scan(&r.ID, &r.UserID, &r.SourceAppID, &r.EventType, &r.TargetAppID, &r.ActionID, &mappingRaw, &r.Enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		unmarshalRuleMapping(mappingRaw, &r)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGStore) ListUserRules(ctx context.Context, userID uuid.UUID, sourceAppID string) ([]AutomationRuleRecord, error) {
	query := `
SELECT id, user_id, source_app_id, event_type, target_app_id, action_id, mapping_json, enabled, created_at
FROM automation_rules
WHERE user_id = $1`
	args := []any{userID}
	if sourceAppID != "" {
		query += ` AND source_app_id = $2`
		args = append(args, sourceAppID)
	}
	query += ` ORDER BY created_at DESC`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("ecosystem: list user rules: %w", err)
	}
	defer rows.Close()

	var out []AutomationRuleRecord
	for rows.Next() {
		var r AutomationRuleRecord
		var mappingRaw []byte
		if err := rows.Scan(&r.ID, &r.UserID, &r.SourceAppID, &r.EventType, &r.TargetAppID, &r.ActionID, &mappingRaw, &r.Enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		unmarshalRuleMapping(mappingRaw, &r)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGStore) UpsertRule(ctx context.Context, rec AutomationRuleRecord) (AutomationRuleRecord, error) {
	mappingRaw := marshalRuleMapping(rec)
	var out AutomationRuleRecord
	var outMapping []byte
	err := s.pool.QueryRow(ctx, `
INSERT INTO automation_rules (
	id, user_id, source_app_id, event_type, target_app_id, action_id, mapping_json, enabled
) VALUES (
	$1, $2, $3, $4, $5, $6, $7::jsonb, $8
)
ON CONFLICT (id) DO UPDATE SET
	source_app_id = EXCLUDED.source_app_id,
	event_type    = EXCLUDED.event_type,
	target_app_id = EXCLUDED.target_app_id,
	action_id     = EXCLUDED.action_id,
	mapping_json  = EXCLUDED.mapping_json,
	enabled       = EXCLUDED.enabled
WHERE automation_rules.user_id = EXCLUDED.user_id
RETURNING id, user_id, source_app_id, event_type, target_app_id, action_id, mapping_json, enabled, created_at`,
		rec.ID, rec.UserID, rec.SourceAppID, rec.EventType, rec.TargetAppID, rec.ActionID, string(mappingRaw), rec.Enabled,
	).Scan(&out.ID, &out.UserID, &out.SourceAppID, &out.EventType, &out.TargetAppID, &out.ActionID, &outMapping, &out.Enabled, &out.CreatedAt)
	if err != nil {
		return AutomationRuleRecord{}, fmt.Errorf("ecosystem: upsert automation rule: %w", err)
	}
	unmarshalRuleMapping(outMapping, &out)
	return out, nil
}

func (s *PGStore) ListAppManifests(ctx context.Context) ([]AppManifestRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT app_id, manifest_json FROM apps ORDER BY app_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("ecosystem: list app manifests: %w", err)
	}
	defer rows.Close()

	var out []AppManifestRecord
	for rows.Next() {
		var appID string
		var raw []byte
		if err := rows.Scan(&appID, &raw); err != nil {
			return nil, err
		}
		var m AppManifestRecord
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &m)
		}
		if m.AppID == "" {
			m.AppID = appID
		}
		if m.Name == "" {
			m.Name = appID
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func protoPriorityToDB(p ecosystemv1.NotificationPriority) string {
	switch p {
	case ecosystemv1.NotificationPriority_NOTIFICATION_PRIORITY_LOW:
		return "LOW"
	case ecosystemv1.NotificationPriority_NOTIFICATION_PRIORITY_HIGH:
		return "HIGH"
	case ecosystemv1.NotificationPriority_NOTIFICATION_PRIORITY_URGENT:
		return "CRITICAL"
	default:
		return "NORMAL"
	}
}

func dbPriorityToProto(p string) ecosystemv1.NotificationPriority {
	switch strings.ToUpper(p) {
	case "LOW":
		return ecosystemv1.NotificationPriority_NOTIFICATION_PRIORITY_LOW
	case "HIGH":
		return ecosystemv1.NotificationPriority_NOTIFICATION_PRIORITY_HIGH
	case "CRITICAL", "URGENT":
		return ecosystemv1.NotificationPriority_NOTIFICATION_PRIORITY_URGENT
	default:
		return ecosystemv1.NotificationPriority_NOTIFICATION_PRIORITY_NORMAL
	}
}
