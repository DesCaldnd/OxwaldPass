package users

import (
	"context"
	"errors"
	"fmt"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrNotFound is returned when a user record does not exist.
	ErrNotFound = errors.New("users: user not found")
	// ErrDisabled is returned when a user account has been disabled.
	ErrDisabled = errors.New("users: user account is disabled")
)

// ThemePreferences stores a user's cross-app appearance settings.
type ThemePreferences struct {
	AccentHex     string
	ThemeMode     idv1.ThemeMode
	HighContrast  bool
	ReducedMotion bool
}

// User represents a user profile record.
type User struct {
	ID              string
	Username        string
	DisplayName     string
	Email           string
	EmailVerifiedAt *time.Time
	AvatarURL       string
	Locale          string
	IsOwner         bool
	Theme           ThemePreferences
	DisabledAt      *time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// UpdateProfileInput specifies fields to update on a user profile.
// Nil pointer fields are left unchanged.
type UpdateProfileInput struct {
	DisplayName *string
	AvatarURL   *string
	Locale      *string
	Theme       *ThemePreferences
}

// Store defines persistence operations for user profiles.
type Store interface {
	GetByID(ctx context.Context, userID string) (*User, error)
	UpdateProfile(ctx context.Context, userID string, in UpdateProfileInput) (*User, error)
}

// PGStore is a PostgreSQL-backed implementation of Store using pgxpool.Pool.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore creates a new PGStore using the provided pgxpool.Pool.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

// GetByID retrieves a user profile by UUID.
func (s *PGStore) GetByID(ctx context.Context, userID string) (*User, error) {
	if s.pool == nil {
		return nil, errors.New("users: nil pgxpool")
	}

	const q = `
		SELECT id::text, username::text, display_name, email::text, email_verified_at,
		       avatar_url, is_owner, appearance_mode, accent_override_hex, disabled_at, created_at
		FROM users
		WHERE id = $1::uuid
	`

	var (
		u              User
		appearanceMode string
		accentHex      string
	)
	err := s.pool.QueryRow(ctx, q, userID).Scan(
		&u.ID,
		&u.Username,
		&u.DisplayName,
		&u.Email,
		&u.EmailVerifiedAt,
		&u.AvatarURL,
		&u.IsOwner,
		&appearanceMode,
		&accentHex,
		&u.DisabledAt,
		&u.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("users: get by id: %w", err)
	}

	u.Theme = ThemePreferences{
		AccentHex: accentHex,
		ThemeMode: appearanceModeToProto(appearanceMode),
	}
	u.UpdatedAt = u.CreatedAt
	return &u, nil
}

// UpdateProfile updates mutable user profile fields in PostgreSQL.
func (s *PGStore) UpdateProfile(ctx context.Context, userID string, in UpdateProfileInput) (*User, error) {
	if s.pool == nil {
		return nil, errors.New("users: nil pgxpool")
	}

	existing, err := s.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if existing.DisabledAt != nil {
		return nil, ErrDisabled
	}

	var accentHex *string
	var appearanceMode string
	if in.Theme != nil {
		accentHex = &in.Theme.AccentHex
		switch in.Theme.ThemeMode {
		case idv1.ThemeMode_THEME_MODE_SYSTEM:
			appearanceMode = "SYSTEM"
		case idv1.ThemeMode_THEME_MODE_LIGHT:
			appearanceMode = "LIGHT"
		case idv1.ThemeMode_THEME_MODE_DARK:
			appearanceMode = "DARK"
		}
	}

	const q = `
		UPDATE users
		SET display_name = COALESCE($2, display_name),
		    avatar_url = COALESCE($3, avatar_url),
		    theme_mode = CASE WHEN $4::text IS NULL THEN theme_mode
		                      WHEN $4 = '' THEN 'PER_APP'
		                      ELSE 'UNIFIED_ACCENT' END,
		    accent_override_hex = COALESCE($4, accent_override_hex),
		    appearance_mode = COALESCE(NULLIF($5, ''), appearance_mode)
		WHERE id = $1::uuid AND disabled_at IS NULL
		RETURNING id::text, username::text, display_name, email::text, email_verified_at,
		          avatar_url, is_owner, appearance_mode, accent_override_hex, disabled_at, created_at
	`

	var (
		u                 User
		outAppearanceMode string
		outAccentHex      string
	)
	err = s.pool.QueryRow(ctx, q, userID, in.DisplayName, in.AvatarURL, accentHex, appearanceMode).Scan(
		&u.ID,
		&u.Username,
		&u.DisplayName,
		&u.Email,
		&u.EmailVerifiedAt,
		&u.AvatarURL,
		&u.IsOwner,
		&outAppearanceMode,
		&outAccentHex,
		&u.DisabledAt,
		&u.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("users: update profile: %w", err)
	}

	u.Locale = existing.Locale
	if in.Locale != nil {
		u.Locale = *in.Locale
	}
	u.Theme = ThemePreferences{
		AccentHex: outAccentHex,
		ThemeMode: appearanceModeToProto(outAppearanceMode),
	}
	if in.Theme != nil {
		u.Theme.HighContrast = in.Theme.HighContrast
		u.Theme.ReducedMotion = in.Theme.ReducedMotion
	}
	u.UpdatedAt = time.Now().UTC()
	return &u, nil
}

func appearanceModeToProto(mode string) idv1.ThemeMode {
	switch mode {
	case "LIGHT":
		return idv1.ThemeMode_THEME_MODE_LIGHT
	case "DARK":
		return idv1.ThemeMode_THEME_MODE_DARK
	default:
		return idv1.ThemeMode_THEME_MODE_SYSTEM
	}
}
