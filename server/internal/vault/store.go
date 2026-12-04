package vault

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrNotFound is returned when a vault blob slot does not exist.
	ErrNotFound = errors.New("vault: blob not found")
	// ErrVersionConflict is returned when optimistic locking expected_version does not match.
	ErrVersionConflict = errors.New("vault: version conflict")
)

// BlobMeta represents a row in the vault_blobs table.
type BlobMeta struct {
	UserID      uuid.UUID
	AppID       string
	SlotKey     string
	Version     int64
	SizeBytes   int64
	StoragePath string
	Nonce       []byte
	KDFSalt     []byte
	UpdatedAt   time.Time
}

// Store abstracts PostgreSQL metadata operations for the E2EE Vault.
type Store interface {
	GetMeta(ctx context.Context, userID uuid.UUID, appID, slotKey string) (BlobMeta, error)
	ListMeta(ctx context.Context, userID uuid.UUID, appID string) ([]BlobMeta, error)
	GetUserTotalBytes(ctx context.Context, userID uuid.UUID) (int64, error)

	// UpsertMeta atomically creates (when expectedVersion == 0) or updates (when
	// current version == expectedVersion) a vault_blobs row, returning the updated BlobMeta.
	// Returns ErrVersionConflict if optimistic locking fails.
	UpsertMeta(ctx context.Context, meta BlobMeta, expectedVersion int64) (BlobMeta, error)

	// DeleteMeta removes a vault_blobs row. If expectedVersion > 0, enforces optimistic locking.
	// Returns the deleted BlobMeta (so caller can delete the underlying blob file),
	// ErrNotFound if absent, or ErrVersionConflict on version mismatch.
	DeleteMeta(ctx context.Context, userID uuid.UUID, appID, slotKey string, expectedVersion int64) (BlobMeta, error)
}

// PGStore is the PostgreSQL implementation of vault.Store.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore creates a PostgreSQL-backed Vault Store.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

func (s *PGStore) GetMeta(ctx context.Context, userID uuid.UUID, appID, slotKey string) (BlobMeta, error) {
	var m BlobMeta
	err := s.pool.QueryRow(ctx, `
SELECT user_id, app_id, slot_key, version, size_bytes, storage_path, nonce, kdf_salt, updated_at
FROM vault_blobs
WHERE user_id = $1 AND app_id = $2 AND slot_key = $3`,
		userID, appID, slotKey,
	).Scan(&m.UserID, &m.AppID, &m.SlotKey, &m.Version, &m.SizeBytes, &m.StoragePath, &m.Nonce, &m.KDFSalt, &m.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return BlobMeta{}, ErrNotFound
		}
		return BlobMeta{}, fmt.Errorf("vault: get meta: %w", err)
	}
	return m, nil
}

func (s *PGStore) ListMeta(ctx context.Context, userID uuid.UUID, appID string) ([]BlobMeta, error) {
	rows, err := s.pool.Query(ctx, `
SELECT user_id, app_id, slot_key, version, size_bytes, storage_path, nonce, kdf_salt, updated_at
FROM vault_blobs
WHERE user_id = $1 AND app_id = $2
ORDER BY slot_key ASC`,
		userID, appID,
	)
	if err != nil {
		return nil, fmt.Errorf("vault: list meta: %w", err)
	}
	defer rows.Close()

	var out []BlobMeta
	for rows.Next() {
		var m BlobMeta
		if err := rows.Scan(&m.UserID, &m.AppID, &m.SlotKey, &m.Version, &m.SizeBytes, &m.StoragePath, &m.Nonce, &m.KDFSalt, &m.UpdatedAt); err != nil {
			return nil, fmt.Errorf("vault: scan meta: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *PGStore) GetUserTotalBytes(ctx context.Context, userID uuid.UUID) (int64, error) {
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(SUM(size_bytes), 0) FROM vault_blobs WHERE user_id = $1`, userID).Scan(&total); err != nil {
		return 0, fmt.Errorf("vault: get user total bytes: %w", err)
	}
	return total, nil
}

func (s *PGStore) UpsertMeta(ctx context.Context, meta BlobMeta, expectedVersion int64) (BlobMeta, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return BlobMeta{}, fmt.Errorf("vault: begin upsert tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var currentVersion int64
	err = tx.QueryRow(ctx, `
SELECT version FROM vault_blobs
WHERE user_id = $1 AND app_id = $2 AND slot_key = $3
FOR UPDATE`,
		meta.UserID, meta.AppID, meta.SlotKey,
	).Scan(&currentVersion)

	exists := true
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			exists = false
			currentVersion = 0
		} else {
			return BlobMeta{}, fmt.Errorf("vault: lock existing meta: %w", err)
		}
	}

	if expectedVersion != currentVersion {
		return BlobMeta{}, ErrVersionConflict
	}

	var saved BlobMeta
	if !exists {
		err = tx.QueryRow(ctx, `
INSERT INTO vault_blobs (
	user_id, app_id, slot_key, version, size_bytes, storage_path, nonce, kdf_salt, updated_at
) VALUES ($1, $2, $3, 1, $4, $5, $6, $7, NOW())
RETURNING user_id, app_id, slot_key, version, size_bytes, storage_path, nonce, kdf_salt, updated_at`,
			meta.UserID, meta.AppID, meta.SlotKey, meta.SizeBytes, meta.StoragePath, meta.Nonce, meta.KDFSalt,
		).Scan(&saved.UserID, &saved.AppID, &saved.SlotKey, &saved.Version, &saved.SizeBytes, &saved.StoragePath, &saved.Nonce, &saved.KDFSalt, &saved.UpdatedAt)
	} else {
		err = tx.QueryRow(ctx, `
UPDATE vault_blobs
SET version      = version + 1,
    size_bytes   = $4,
    storage_path = $5,
    nonce        = $6,
    kdf_salt     = $7,
    updated_at   = NOW()
WHERE user_id = $1 AND app_id = $2 AND slot_key = $3 AND version = $8
RETURNING user_id, app_id, slot_key, version, size_bytes, storage_path, nonce, kdf_salt, updated_at`,
			meta.UserID, meta.AppID, meta.SlotKey, meta.SizeBytes, meta.StoragePath, meta.Nonce, meta.KDFSalt, expectedVersion,
		).Scan(&saved.UserID, &saved.AppID, &saved.SlotKey, &saved.Version, &saved.SizeBytes, &saved.StoragePath, &saved.Nonce, &saved.KDFSalt, &saved.UpdatedAt)
	}
	if err != nil {
		return BlobMeta{}, fmt.Errorf("vault: save meta: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return BlobMeta{}, fmt.Errorf("vault: commit upsert tx: %w", err)
	}
	return saved, nil
}

func (s *PGStore) DeleteMeta(ctx context.Context, userID uuid.UUID, appID, slotKey string, expectedVersion int64) (BlobMeta, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return BlobMeta{}, fmt.Errorf("vault: begin delete tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var existing BlobMeta
	err = tx.QueryRow(ctx, `
SELECT user_id, app_id, slot_key, version, size_bytes, storage_path, nonce, kdf_salt, updated_at
FROM vault_blobs
WHERE user_id = $1 AND app_id = $2 AND slot_key = $3
FOR UPDATE`,
		userID, appID, slotKey,
	).Scan(&existing.UserID, &existing.AppID, &existing.SlotKey, &existing.Version, &existing.SizeBytes, &existing.StoragePath, &existing.Nonce, &existing.KDFSalt, &existing.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return BlobMeta{}, ErrNotFound
		}
		return BlobMeta{}, fmt.Errorf("vault: lock meta for delete: %w", err)
	}

	if expectedVersion > 0 && existing.Version != expectedVersion {
		return BlobMeta{}, ErrVersionConflict
	}

	if _, err := tx.Exec(ctx, `DELETE FROM vault_blobs WHERE user_id = $1 AND app_id = $2 AND slot_key = $3`, userID, appID, slotKey); err != nil {
		return BlobMeta{}, fmt.Errorf("vault: delete meta: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return BlobMeta{}, fmt.Errorf("vault: commit delete tx: %w", err)
	}
	return existing, nil
}
