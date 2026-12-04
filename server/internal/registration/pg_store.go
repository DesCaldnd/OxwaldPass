package registration

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PGStore implements Store backed by PostgreSQL 17.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore creates a PostgreSQL-backed registration Store.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

func (s *PGStore) GetMode(ctx context.Context) (Mode, error) {
	var raw string
	err := s.pool.QueryRow(ctx, `SELECT mode FROM registration_settings WHERE id = 1`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return ModeInviteOnly, nil
	}
	if err != nil {
		return "", err
	}
	return Mode(raw), nil
}

func (s *PGStore) SetMode(ctx context.Context, mode Mode, updatedAt time.Time) error {
	const query = `
INSERT INTO registration_settings (id, mode, updated_at)
VALUES (1, $1, $2)
ON CONFLICT (id) DO UPDATE
SET mode = EXCLUDED.mode,
    updated_at = EXCLUDED.updated_at`
	_, err := s.pool.Exec(ctx, query, string(mode), updatedAt)
	return err
}

func (s *PGStore) CreateInvite(ctx context.Context, inv Invite) error {
	const query = `
INSERT INTO invites (
	id, code, token, created_by, target_group_type, target_group_id,
	target_role, max_uses, used_count, expires_at, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`

	_, err := s.pool.Exec(ctx, query,
		inv.ID, inv.Code, inv.Token, inv.CreatedBy, inv.TargetGroupType, inv.TargetGroupID,
		inv.TargetRole, inv.MaxUses, inv.UsedCount, inv.ExpiresAt, inv.CreatedAt)
	return err
}

func (s *PGStore) GetInviteByCodeOrToken(ctx context.Context, codeOrToken string) (Invite, error) {
	const query = `
SELECT id, code, token, created_by, target_group_type, target_group_id,
       target_role, max_uses, used_count, expires_at, revoked_at, created_at
FROM invites
WHERE token = $1 OR UPPER(code) = $2`

	var inv Invite
	err := s.pool.QueryRow(ctx, query, codeOrToken, strings.ToUpper(codeOrToken)).Scan(
		&inv.ID, &inv.Code, &inv.Token, &inv.CreatedBy, &inv.TargetGroupType, &inv.TargetGroupID,
		&inv.TargetRole, &inv.MaxUses, &inv.UsedCount, &inv.ExpiresAt, &inv.RevokedAt, &inv.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Invite{}, ErrInviteNotFound
	}
	return inv, err
}

func (s *PGStore) ListInvites(ctx context.Context, createdBy *uuid.UUID) ([]Invite, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if createdBy != nil {
		rows, err = s.pool.Query(ctx, `
SELECT id, code, token, created_by, target_group_type, target_group_id,
       target_role, max_uses, used_count, expires_at, revoked_at, created_at
FROM invites
WHERE created_by = $1
ORDER BY created_at DESC`, *createdBy)
	} else {
		rows, err = s.pool.Query(ctx, `
SELECT id, code, token, created_by, target_group_type, target_group_id,
       target_role, max_uses, used_count, expires_at, revoked_at, created_at
FROM invites
ORDER BY created_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Invite
	for rows.Next() {
		var inv Invite
		if err := rows.Scan(
			&inv.ID, &inv.Code, &inv.Token, &inv.CreatedBy, &inv.TargetGroupType, &inv.TargetGroupID,
			&inv.TargetRole, &inv.MaxUses, &inv.UsedCount, &inv.ExpiresAt, &inv.RevokedAt, &inv.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (s *PGStore) RevokeInvite(ctx context.Context, id uuid.UUID, revokedAt time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE invites SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, id, revokedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrInviteNotFound
	}
	return nil
}

func (s *PGStore) UserExistsByEmailOrUsername(ctx context.Context, email, username string) (bool, bool, error) {
	var emailTaken, usernameTaken bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)`, email).Scan(&emailTaken); err != nil {
		return false, false, err
	}
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE username = $1)`, username).Scan(&usernameTaken); err != nil {
		return false, false, err
	}
	return emailTaken, usernameTaken, nil
}

func (s *PGStore) RegisterUserWithInvite(ctx context.Context, user User, inviteID uuid.UUID, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Lock invite row for update and validate usage constraints atomically.
	var (
		groupType string
		groupID   *uuid.UUID
		role      string
		maxUses   int
		usedCount int
		expiresAt time.Time
		revokedAt *time.Time
	)
	err = tx.QueryRow(ctx, `
SELECT target_group_type, target_group_id, target_role, max_uses, used_count, expires_at, revoked_at
FROM invites
WHERE id = $1
FOR UPDATE`, inviteID).Scan(&groupType, &groupID, &role, &maxUses, &usedCount, &expiresAt, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInviteNotFound
	}
	if err != nil {
		return err
	}
	if revokedAt != nil {
		return ErrInviteRevoked
	}
	if !now.Before(expiresAt) {
		return ErrInviteExpired
	}
	if usedCount >= maxUses {
		return ErrInviteExhausted
	}

	if _, err := tx.Exec(ctx, `
INSERT INTO users (id, username, display_name, email, password_hash, is_owner, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		user.ID, user.Username, user.DisplayName, user.Email, user.PasswordHash, user.IsOwner, user.CreatedAt); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `UPDATE invites SET used_count = used_count + 1 WHERE id = $1`, inviteID); err != nil {
		return err
	}

	if groupType == TargetFamily && groupID != nil {
		if _, err := tx.Exec(ctx, `
INSERT INTO family_members (user_id, family_id, role, joined_at)
VALUES ($1, $2, $3, $4)`,
			user.ID, *groupID, role, now); err != nil {
			return err
		}
	} else if groupType == TargetTeam && groupID != nil {
		if _, err := tx.Exec(ctx, `
INSERT INTO team_members (team_id, user_id, role, joined_at)
VALUES ($1, $2, $3, $4)`,
			*groupID, user.ID, role, now); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

func (s *PGStore) CreateAccessRequest(ctx context.Context, req AccessRequest) error {
	const query = `
INSERT INTO access_requests (id, username, email, display_name, password_hash, note, status, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`
	_, err := s.pool.Exec(ctx, query,
		req.ID, req.Username, req.Email, req.DisplayName, req.PasswordHash, req.Note, req.Status, req.CreatedAt)
	return err
}

func (s *PGStore) ListAccessRequests(ctx context.Context, status string) ([]AccessRequest, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if status != "" {
		rows, err = s.pool.Query(ctx, `
SELECT id, username, email, display_name, password_hash, note, status, reviewed_by, reviewed_at, created_at
FROM access_requests
WHERE status = $1
ORDER BY created_at DESC`, status)
	} else {
		rows, err = s.pool.Query(ctx, `
SELECT id, username, email, display_name, password_hash, note, status, reviewed_by, reviewed_at, created_at
FROM access_requests
ORDER BY created_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AccessRequest
	for rows.Next() {
		var r AccessRequest
		if err := rows.Scan(
			&r.ID, &r.Username, &r.Email, &r.DisplayName, &r.PasswordHash,
			&r.Note, &r.Status, &r.ReviewedBy, &r.ReviewedAt, &r.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGStore) ApproveAccessRequest(ctx context.Context, requestID, reviewerID, newUserID uuid.UUID, now time.Time) (User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var req AccessRequest
	err = tx.QueryRow(ctx, `
SELECT id, username, email, display_name, password_hash, status
FROM access_requests
WHERE id = $1
FOR UPDATE`, requestID).Scan(&req.ID, &req.Username, &req.Email, &req.DisplayName, &req.PasswordHash, &req.Status)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrAccessRequestNotFound
	}
	if err != nil {
		return User{}, err
	}
	if req.Status != RequestPending {
		return User{}, ErrAccessRequestProcessed
	}

	user := User{
		ID:           newUserID,
		Username:     req.Username,
		DisplayName:  req.DisplayName,
		Email:        req.Email,
		PasswordHash: req.PasswordHash,
		CreatedAt:    now,
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO users (id, username, display_name, email, password_hash, is_owner, created_at)
VALUES ($1, $2, $3, $4, $5, FALSE, $6)`,
		user.ID, user.Username, user.DisplayName, user.Email, user.PasswordHash, user.CreatedAt); err != nil {
		return User{}, err
	}

	if _, err := tx.Exec(ctx, `
UPDATE access_requests
SET status = 'APPROVED', reviewed_by = $2, reviewed_at = $3
WHERE id = $1`, requestID, reviewerID, now); err != nil {
		return User{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return User{}, err
	}
	return user, nil
}

func (s *PGStore) RejectAccessRequest(ctx context.Context, requestID, reviewerID uuid.UUID, now time.Time) error {
	tag, err := s.pool.Exec(ctx, `
UPDATE access_requests
SET status = 'REJECTED', reviewed_by = $2, reviewed_at = $3
WHERE id = $1 AND status = 'PENDING'`, requestID, reviewerID, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrAccessRequestNotFound
	}
	return nil
}
