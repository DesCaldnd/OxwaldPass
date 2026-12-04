package oidc

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PGStore implements Store backed by PostgreSQL 17.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore creates a PostgreSQL-backed OIDC Store.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

func (s *PGStore) GetApp(ctx context.Context, appID string) (App, error) {
	const query = `
SELECT app_id, tier, client_secret_hash, redirect_uris, allowed_scopes
FROM apps
WHERE app_id = $1`

	var app App
	err := s.pool.QueryRow(ctx, query, appID).Scan(
		&app.AppID, &app.Tier, &app.ClientSecretHash, &app.RedirectURIs, &app.AllowedScopes,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return App{}, ErrNotFound
	}
	return app, err
}

func (s *PGStore) GetUserClaimsInfo(ctx context.Context, userID uuid.UUID) (UserClaimsInfo, error) {
	const userQuery = `
SELECT id, username, display_name, email, email_verified_at, avatar_url, disabled_at
FROM users
WHERE id = $1`

	var info UserClaimsInfo
	err := s.pool.QueryRow(ctx, userQuery, userID).Scan(
		&info.UserID, &info.Username, &info.DisplayName, &info.Email,
		&info.EmailVerifiedAt, &info.AvatarURL, &info.DisabledAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return UserClaimsInfo{}, ErrNotFound
	}
	if err != nil {
		return UserClaimsInfo{}, err
	}

	var familyID uuid.UUID
	err = s.pool.QueryRow(ctx, `SELECT family_id FROM family_members WHERE user_id = $1`, userID).Scan(&familyID)
	if err == nil {
		info.FamilyID = familyID.String()
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return UserClaimsInfo{}, err
	}

	const teamsQuery = `
SELECT team_id, role
FROM team_members
WHERE user_id = $1 AND (expires_at IS NULL OR expires_at > NOW())`
	rows, err := s.pool.Query(ctx, teamsQuery, userID)
	if err != nil {
		return UserClaimsInfo{}, err
	}
	defer rows.Close()

	teams := make(map[string]string)
	for rows.Next() {
		var (
			teamID uuid.UUID
			role   string
		)
		if err := rows.Scan(&teamID, &role); err != nil {
			return UserClaimsInfo{}, err
		}
		teams[teamID.String()] = role
	}
	if err := rows.Err(); err != nil {
		return UserClaimsInfo{}, err
	}
	if len(teams) > 0 {
		info.Teams = teams
	}
	return info, nil
}

func (s *PGStore) CreateAuthCode(ctx context.Context, rec AuthCodeRecord) error {
	const query = `
INSERT INTO oauth_codes (
	code_hash, app_id, user_id, device_id, redirect_uri, scopes,
	code_challenge, code_challenge_method, nonce, expires_at, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`

	_, err := s.pool.Exec(ctx, query,
		rec.CodeHash, rec.AppID, rec.UserID, rec.DeviceID, rec.RedirectURI, rec.Scopes,
		rec.CodeChallenge, rec.CodeChallengeMethod, rec.Nonce, rec.ExpiresAt, rec.CreatedAt)
	return err
}

func (s *PGStore) ConsumeAuthCode(ctx context.Context, codeHash string, now time.Time) (AuthCodeRecord, error) {
	const query = `
UPDATE oauth_codes
SET consumed_at = $2
WHERE code_hash = $1 AND consumed_at IS NULL AND expires_at > $2
RETURNING code_hash, app_id, user_id, device_id, redirect_uri, scopes,
          code_challenge, code_challenge_method, nonce, expires_at, consumed_at, created_at`

	var rec AuthCodeRecord
	err := s.pool.QueryRow(ctx, query, codeHash, now).Scan(
		&rec.CodeHash, &rec.AppID, &rec.UserID, &rec.DeviceID, &rec.RedirectURI, &rec.Scopes,
		&rec.CodeChallenge, &rec.CodeChallengeMethod, &rec.Nonce, &rec.ExpiresAt, &rec.ConsumedAt, &rec.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuthCodeRecord{}, ErrInvalidGrant
	}
	return rec, err
}

func (s *PGStore) CreateSession(ctx context.Context, rec SessionRecord) error {
	var ipVal any
	if rec.IP != "" {
		if parsed := net.ParseIP(rec.IP); parsed != nil {
			ipVal = parsed.String()
		}
	}
	const query = `
INSERT INTO sessions (
	id, user_id, device_id, app_id, refresh_token_hash, scopes,
	ip, user_agent, sliding_expires_at, created_at, last_refreshed_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`

	_, err := s.pool.Exec(ctx, query,
		rec.ID, rec.UserID, rec.DeviceID, rec.AppID, rec.RefreshTokenHash, rec.Scopes,
		ipVal, rec.UserAgent, rec.SlidingExpiresAt, rec.CreatedAt, rec.LastRefreshedAt)
	return err
}

func (s *PGStore) GetSessionByRefreshHash(ctx context.Context, refreshHash string) (SessionRecord, error) {
	const query = `
SELECT id, user_id, device_id, app_id, refresh_token_hash, scopes,
       COALESCE(host(ip), ''), user_agent, sliding_expires_at, revoked_at, created_at, last_refreshed_at
FROM sessions
WHERE refresh_token_hash = $1`

	var rec SessionRecord
	err := s.pool.QueryRow(ctx, query, refreshHash).Scan(
		&rec.ID, &rec.UserID, &rec.DeviceID, &rec.AppID, &rec.RefreshTokenHash, &rec.Scopes,
		&rec.IP, &rec.UserAgent, &rec.SlidingExpiresAt, &rec.RevokedAt, &rec.CreatedAt, &rec.LastRefreshedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return SessionRecord{}, ErrNotFound
	}
	return rec, err
}

func (s *PGStore) RotateSessionRefreshToken(ctx context.Context, sessionID uuid.UUID, oldHash, newHash string, newSlidingExp, now time.Time) error {
	const query = `
UPDATE sessions
SET refresh_token_hash = $3,
    sliding_expires_at = $4,
    last_refreshed_at = $5
WHERE id = $1 AND refresh_token_hash = $2 AND revoked_at IS NULL`

	tag, err := s.pool.Exec(ctx, query, sessionID, oldHash, newHash, newSlidingExp, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrInvalidGrant
	}
	return nil
}

func (s *PGStore) RevokeSessionByRefreshHash(ctx context.Context, refreshHash string, now time.Time) (SessionRecord, bool, error) {
	const query = `
UPDATE sessions
SET revoked_at = $2
WHERE refresh_token_hash = $1 AND revoked_at IS NULL
RETURNING id, user_id, device_id, app_id, refresh_token_hash, scopes,
          COALESCE(host(ip), ''), user_agent, sliding_expires_at, revoked_at, created_at, last_refreshed_at`

	var rec SessionRecord
	err := s.pool.QueryRow(ctx, query, refreshHash, now).Scan(
		&rec.ID, &rec.UserID, &rec.DeviceID, &rec.AppID, &rec.RefreshTokenHash, &rec.Scopes,
		&rec.IP, &rec.UserAgent, &rec.SlidingExpiresAt, &rec.RevokedAt, &rec.CreatedAt, &rec.LastRefreshedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return SessionRecord{}, false, nil
	}
	if err != nil {
		return SessionRecord{}, false, err
	}
	return rec, true, nil
}

func (s *PGStore) CreateDeviceCode(ctx context.Context, rec DeviceCodeRecord) error {
	const query = `
INSERT INTO device_codes (
	device_code_hash, user_code, app_id, scopes, status, interval_sec, expires_at, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`
	_, err := s.pool.Exec(ctx, query,
		rec.DeviceCodeHash, rec.UserCode, rec.AppID, rec.Scopes,
		rec.Status, rec.IntervalSec, rec.ExpiresAt, rec.CreatedAt)
	return err
}

func (s *PGStore) GetDeviceCodeByHash(ctx context.Context, hash string) (DeviceCodeRecord, error) {
	const query = `
SELECT device_code_hash, user_code, app_id, scopes, user_id, device_id,
       status, interval_sec, last_polled_at, expires_at, created_at
FROM device_codes
WHERE device_code_hash = $1`
	return s.scanDeviceCode(ctx, query, hash)
}

func (s *PGStore) GetDeviceCodeByUserCode(ctx context.Context, userCode string) (DeviceCodeRecord, error) {
	const query = `
SELECT device_code_hash, user_code, app_id, scopes, user_id, device_id,
       status, interval_sec, last_polled_at, expires_at, created_at
FROM device_codes
WHERE user_code = $1`
	return s.scanDeviceCode(ctx, query, userCode)
}

func (s *PGStore) scanDeviceCode(ctx context.Context, query, arg string) (DeviceCodeRecord, error) {
	var rec DeviceCodeRecord
	err := s.pool.QueryRow(ctx, query, arg).Scan(
		&rec.DeviceCodeHash, &rec.UserCode, &rec.AppID, &rec.Scopes, &rec.UserID, &rec.DeviceID,
		&rec.Status, &rec.IntervalSec, &rec.LastPolledAt, &rec.ExpiresAt, &rec.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return DeviceCodeRecord{}, ErrNotFound
	}
	return rec, err
}

func (s *PGStore) UpdateDeviceCodePoll(ctx context.Context, hash string, polledAt time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE device_codes SET last_polled_at = $2 WHERE device_code_hash = $1`, hash, polledAt)
	return err
}

func (s *PGStore) ApproveDeviceCode(ctx context.Context, userCode string, userID uuid.UUID, deviceID *uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `
UPDATE device_codes
SET status = 'APPROVED', user_id = $2, device_id = $3
WHERE user_code = $1 AND status = 'PENDING' AND expires_at > NOW()`,
		userCode, userID, deviceID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrInvalidGrant
	}
	return nil
}

func (s *PGStore) DenyDeviceCode(ctx context.Context, userCode string) error {
	tag, err := s.pool.Exec(ctx, `
UPDATE device_codes
SET status = 'DENIED'
WHERE user_code = $1 AND status = 'PENDING'`, userCode)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PGStore) ConsumeDeviceCode(ctx context.Context, hash string) error {
	tag, err := s.pool.Exec(ctx, `
UPDATE device_codes
SET status = 'CONSUMED'
WHERE device_code_hash = $1 AND status = 'APPROVED'`, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrInvalidGrant
	}
	return nil
}
