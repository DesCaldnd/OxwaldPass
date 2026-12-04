package devices

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrNotFound is returned when a device does not exist.
	ErrNotFound = errors.New("devices: device not found")
	// ErrRevoked is returned when an operation targets a revoked device.
	ErrRevoked = errors.New("devices: device is revoked")
)

// Device represents a registered user or worker device.
type Device struct {
	ID           string
	UserID       string
	Name         string
	Platform     idv1.DevicePlatform
	Ed25519Pub   []byte
	X25519Pub    []byte
	Capabilities []string
	LANEndpoints []string
	NtfyTopic    string
	LastSeenAt   time.Time
	RevokedAt    *time.Time
	CreatedAt    time.Time
}

// GroupScope identifies a peer discovery scope (personal user, Family, or Team).
type GroupScope struct {
	GroupType idv1.GroupType
	GroupID   string
	UserID    string
}

// Key returns a canonical map key for the scope.
func (g GroupScope) Key() string {
	switch g.GroupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		return "family:" + g.GroupID
	case idv1.GroupType_GROUP_TYPE_TEAM:
		return "team:" + g.GroupID
	default:
		return "user:" + g.UserID
	}
}

// Store defines persistence operations for devices and group key lookups.
type Store interface {
	Create(ctx context.Context, dev Device) (*Device, error)
	GetByID(ctx context.Context, deviceID string) (*Device, error)
	UpdateHeartbeat(ctx context.Context, deviceID string, capabilities, lanEndpoints []string, lastSeenAt time.Time) (*Device, error)
	ListByUser(ctx context.Context, userID string, includeRevoked bool) ([]*Device, error)
	Revoke(ctx context.Context, deviceID string, revokedAt time.Time) (*Device, error)
	IsGroupMember(ctx context.Context, groupType idv1.GroupType, groupID, userID string) (bool, error)
	ListGroupActiveDevices(ctx context.Context, groupType idv1.GroupType, groupID string) ([]*Device, error)
	ListUserGroupScopes(ctx context.Context, userID string) ([]GroupScope, error)
}

// PGStore is a PostgreSQL-backed implementation of Store using pgxpool.Pool.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore creates a new PGStore backed by pool.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

func (s *PGStore) Create(ctx context.Context, dev Device) (*Device, error) {
	if s.pool == nil {
		return nil, errors.New("devices: nil pgxpool")
	}

	lanJSON, err := json.Marshal(nonNilSlice(dev.LANEndpoints))
	if err != nil {
		return nil, fmt.Errorf("devices: marshal lan_endpoints: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	// Serialize retries for the same key without changing existing device IDs.
	if _, err := tx.Exec(ctx, `
		SELECT pg_advisory_xact_lock(hashtextextended('device:' || ($1::uuid)::text || ':' || encode($2::bytea, 'hex'), 0))
	`, dev.UserID, dev.Ed25519Pub); err != nil {
		return nil, fmt.Errorf("devices: lock registration: %w", err)
	}
	existing, err := scanDevice(tx.QueryRow(ctx, `
		SELECT id::text, user_id::text, name, platform, ed25519_pub, x25519_pub,
		       capabilities, lan_endpoints_json, ntfy_topic, last_seen_at, revoked_at, created_at
		FROM devices
		WHERE user_id = $1 AND ed25519_pub = $2
		ORDER BY (revoked_at IS NOT NULL), created_at, id
		LIMIT 1
	`, dev.UserID, dev.Ed25519Pub))
	if err == nil {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("devices: find registered key: %w", err)
	}

	const q = `
		INSERT INTO devices (id, user_id, name, platform, ed25519_pub, x25519_pub, capabilities, lan_endpoints_json, ntfy_topic, last_seen_at, created_at)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11)
	`
	_, err = tx.Exec(ctx, q,
		dev.ID,
		dev.UserID,
		dev.Name,
		platformToDB(dev.Platform),
		dev.Ed25519Pub,
		nonNilBytes(dev.X25519Pub),
		nonNilSlice(dev.Capabilities),
		string(lanJSON),
		dev.NtfyTopic,
		dev.LastSeenAt,
		dev.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("devices: insert device: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	cp := cloneDevice(dev)
	return &cp, nil
}

func (s *PGStore) GetByID(ctx context.Context, deviceID string) (*Device, error) {
	if s.pool == nil {
		return nil, errors.New("devices: nil pgxpool")
	}

	const q = `
		SELECT id::text, user_id::text, name, platform, ed25519_pub, x25519_pub,
		       capabilities, lan_endpoints_json, ntfy_topic, last_seen_at, revoked_at, created_at
		FROM devices
		WHERE id = $1::uuid
	`
	dev, err := scanDevice(s.pool.QueryRow(ctx, q, deviceID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("devices: get by id: %w", err)
	}
	return dev, nil
}

func (s *PGStore) UpdateHeartbeat(ctx context.Context, deviceID string, capabilities, lanEndpoints []string, lastSeenAt time.Time) (*Device, error) {
	if s.pool == nil {
		return nil, errors.New("devices: nil pgxpool")
	}

	lanJSON, err := json.Marshal(nonNilSlice(lanEndpoints))
	if err != nil {
		return nil, fmt.Errorf("devices: marshal lan_endpoints: %w", err)
	}

	const q = `
		UPDATE devices
		SET capabilities = $2,
		    lan_endpoints_json = $3::jsonb,
		    last_seen_at = $4
		WHERE id = $1::uuid AND revoked_at IS NULL
		RETURNING id::text, user_id::text, name, platform, ed25519_pub, x25519_pub,
		          capabilities, lan_endpoints_json, ntfy_topic, last_seen_at, revoked_at, created_at
	`
	dev, err := scanDevice(s.pool.QueryRow(ctx, q, deviceID, nonNilSlice(capabilities), string(lanJSON), lastSeenAt))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			existing, getErr := s.GetByID(ctx, deviceID)
			if getErr == nil && existing.RevokedAt != nil {
				return nil, ErrRevoked
			}
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("devices: update heartbeat: %w", err)
	}
	return dev, nil
}

func (s *PGStore) ListByUser(ctx context.Context, userID string, includeRevoked bool) ([]*Device, error) {
	if s.pool == nil {
		return nil, errors.New("devices: nil pgxpool")
	}

	q := `
		SELECT id::text, user_id::text, name, platform, ed25519_pub, x25519_pub,
		       capabilities, lan_endpoints_json, ntfy_topic, last_seen_at, revoked_at, created_at
		FROM devices
		WHERE user_id = $1::uuid
	`
	if !includeRevoked {
		q += ` AND revoked_at IS NULL`
	}
	q += ` ORDER BY created_at ASC`

	rows, err := s.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, fmt.Errorf("devices: list by user: %w", err)
	}
	defer rows.Close()

	return scanDevices(rows)
}

func (s *PGStore) Revoke(ctx context.Context, deviceID string, revokedAt time.Time) (*Device, error) {
	if s.pool == nil {
		return nil, errors.New("devices: nil pgxpool")
	}

	const q = `
		WITH revoked_device AS (
			UPDATE devices
			SET revoked_at = COALESCE(revoked_at, $2)
			WHERE id = $1::uuid
			RETURNING *
		), revoked_sessions AS (
			UPDATE sessions s SET revoked_at = d.revoked_at
			FROM revoked_device d WHERE s.device_id = d.id AND s.revoked_at IS NULL
		)
		SELECT id::text, user_id::text, name, platform, ed25519_pub, x25519_pub,
		       capabilities, lan_endpoints_json, ntfy_topic, last_seen_at, revoked_at, created_at
		FROM revoked_device
	`
	dev, err := scanDevice(s.pool.QueryRow(ctx, q, deviceID, revokedAt))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("devices: revoke device: %w", err)
	}
	return dev, nil
}

func (s *PGStore) IsGroupMember(ctx context.Context, groupType idv1.GroupType, groupID, userID string) (bool, error) {
	if s.pool == nil {
		return false, errors.New("devices: nil pgxpool")
	}

	var q string
	switch groupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		q = `SELECT EXISTS(SELECT 1 FROM family_members WHERE family_id = $1::uuid AND user_id = $2::uuid)`
	case idv1.GroupType_GROUP_TYPE_TEAM:
		q = `SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id = $1::uuid AND user_id = $2::uuid AND (expires_at IS NULL OR expires_at > NOW()))`
	default:
		return false, nil
	}

	var exists bool
	if err := s.pool.QueryRow(ctx, q, groupID, userID).Scan(&exists); err != nil {
		return false, fmt.Errorf("devices: check group membership: %w", err)
	}
	return exists, nil
}

func (s *PGStore) ListGroupActiveDevices(ctx context.Context, groupType idv1.GroupType, groupID string) ([]*Device, error) {
	if s.pool == nil {
		return nil, errors.New("devices: nil pgxpool")
	}

	var q string
	switch groupType {
	case idv1.GroupType_GROUP_TYPE_FAMILY:
		q = `
			SELECT d.id::text, d.user_id::text, d.name, d.platform, d.ed25519_pub, d.x25519_pub,
			       d.capabilities, d.lan_endpoints_json, d.ntfy_topic, d.last_seen_at, d.revoked_at, d.created_at
			FROM devices d
			JOIN family_members fm ON fm.user_id = d.user_id
			WHERE fm.family_id = $1::uuid AND d.revoked_at IS NULL
			ORDER BY d.id ASC
		`
	case idv1.GroupType_GROUP_TYPE_TEAM:
		q = `
			SELECT d.id::text, d.user_id::text, d.name, d.platform, d.ed25519_pub, d.x25519_pub,
			       d.capabilities, d.lan_endpoints_json, d.ntfy_topic, d.last_seen_at, d.revoked_at, d.created_at
			FROM devices d
			JOIN team_members tm ON tm.user_id = d.user_id
			WHERE tm.team_id = $1::uuid
			  AND (tm.expires_at IS NULL OR tm.expires_at > NOW())
			  AND d.revoked_at IS NULL
			ORDER BY d.id ASC
		`
	default:
		return nil, ErrNotFound
	}

	rows, err := s.pool.Query(ctx, q, groupID)
	if err != nil {
		return nil, fmt.Errorf("devices: list group active devices: %w", err)
	}
	defer rows.Close()

	return scanDevices(rows)
}

func (s *PGStore) ListUserGroupScopes(ctx context.Context, userID string) ([]GroupScope, error) {
	if s.pool == nil {
		return nil, errors.New("devices: nil pgxpool")
	}

	scopes := []GroupScope{{UserID: userID}}

	var famID string
	err := s.pool.QueryRow(ctx, `SELECT family_id::text FROM family_members WHERE user_id = $1::uuid`, userID).Scan(&famID)
	if err == nil && famID != "" {
		scopes = append(scopes, GroupScope{
			GroupType: idv1.GroupType_GROUP_TYPE_FAMILY,
			GroupID:   famID,
		})
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("devices: list user family scope: %w", err)
	}

	rows, err := s.pool.Query(ctx,
		`SELECT team_id::text FROM team_members WHERE user_id = $1::uuid AND (expires_at IS NULL OR expires_at > NOW())`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("devices: list user team scopes: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var teamID string
		if err := rows.Scan(&teamID); err != nil {
			return nil, fmt.Errorf("devices: scan team scope: %w", err)
		}
		scopes = append(scopes, GroupScope{
			GroupType: idv1.GroupType_GROUP_TYPE_TEAM,
			GroupID:   teamID,
		})
	}
	return scopes, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanDevice(row rowScanner) (*Device, error) {
	var (
		d           Device
		platformStr string
		lanRaw      []byte
	)
	if err := row.Scan(
		&d.ID,
		&d.UserID,
		&d.Name,
		&platformStr,
		&d.Ed25519Pub,
		&d.X25519Pub,
		&d.Capabilities,
		&lanRaw,
		&d.NtfyTopic,
		&d.LastSeenAt,
		&d.RevokedAt,
		&d.CreatedAt,
	); err != nil {
		return nil, err
	}
	d.Platform = dbToPlatform(platformStr)
	if len(lanRaw) > 0 {
		_ = json.Unmarshal(lanRaw, &d.LANEndpoints)
	}
	return &d, nil
}

func scanDevices(rows pgx.Rows) ([]*Device, error) {
	var out []*Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, fmt.Errorf("devices: scan device: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func platformToDB(p idv1.DevicePlatform) string {
	switch p {
	case idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID:
		return "ANDROID"
	case idv1.DevicePlatform_DEVICE_PLATFORM_LINUX:
		return "LINUX"
	case idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS:
		return "WINDOWS"
	case idv1.DevicePlatform_DEVICE_PLATFORM_MACOS:
		return "MACOS"
	case idv1.DevicePlatform_DEVICE_PLATFORM_SERVER_WORKER:
		return "SERVER_WORKER"
	case idv1.DevicePlatform_DEVICE_PLATFORM_WEB:
		return "WEB"
	default:
		return "UNSPECIFIED"
	}
}

func dbToPlatform(s string) idv1.DevicePlatform {
	switch strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(s), "DEVICE_PLATFORM_")) {
	case "ANDROID":
		return idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID
	case "LINUX":
		return idv1.DevicePlatform_DEVICE_PLATFORM_LINUX
	case "WINDOWS":
		return idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS
	case "MACOS":
		return idv1.DevicePlatform_DEVICE_PLATFORM_MACOS
	case "SERVER_WORKER":
		return idv1.DevicePlatform_DEVICE_PLATFORM_SERVER_WORKER
	case "WEB":
		return idv1.DevicePlatform_DEVICE_PLATFORM_WEB
	default:
		return idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED
	}
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nonNilBytes(in []byte) []byte {
	if in == nil {
		return []byte{}
	}
	return in
}

func cloneDevice(d Device) Device {
	cp := d
	cp.Ed25519Pub = append([]byte(nil), d.Ed25519Pub...)
	cp.X25519Pub = append([]byte(nil), d.X25519Pub...)
	cp.Capabilities = append([]string(nil), d.Capabilities...)
	cp.LANEndpoints = append([]string(nil), d.LANEndpoints...)
	if d.RevokedAt != nil {
		t := *d.RevokedAt
		cp.RevokedAt = &t
	}
	return cp
}
