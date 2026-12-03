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
		       avatar_url, is_owner, theme_mode, accent_override_hex, disabled_at, created_at
		FROM users
		WHERE id = $1::uuid
	`

	var (
		u         User
		themeMode string
		accentHex string
	)
	err := s.pool.QueryRow(ctx, q, userID).Scan(
		&u.ID,
		&u.Username,
		&u.DisplayName,
		&u.Email,
		&u.EmailVerifiedAt,
		&u.AvatarURL,
		&u.IsOwner,
		&themeMode,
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
		ThemeMode: dbThemeModeToProto(themeMode),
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

	displayName := existing.DisplayName
	if in.DisplayName != nil {
		displayName = *in.DisplayName
	}
	avatarURL := existing.AvatarURL
	if in.AvatarURL != nil {
		avatarURL = *in.AvatarURL
	}
	accentHex := existing.Theme.AccentHex
	dbThemeMode := protoThemeToDB(existing.Theme.ThemeMode, accentHex)
	if in.Theme != nil {
		accentHex = in.Theme.AccentHex
		dbThemeMode = protoThemeToDB(in.Theme.ThemeMode, accentHex)
	}

	const q = `
		UPDATE users
		SET display_name = $2,
		    avatar_url = $3,
		    theme_mode = $4,
		    accent_override_hex = $5
		WHERE id = $1::uuid AND disabled_at IS NULL
		RETURNING id::text, username::text, display_name, email::text, email_verified_at,
		          avatar_url, is_owner, theme_mode, accent_override_hex, disabled_at, created_at
	`

	var (
		u             User
		outThemeMode  string
		outAccentHex  string
	)
	err = s.pool.QueryRow(ctx, q, userID, displayName, avatarURL, dbThemeMode, accentHex).Scan(
		&u.ID,
		&u.Username,
		&u.DisplayName,
		&u.Email,
		&u.EmailVerifiedAt,
		&u.AvatarURL,
		&u.IsOwner,
		&outThemeMode,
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
		ThemeMode: dbThemeModeToProto(outThemeMode),
	}
	if in.Theme != nil {
		if in.Theme.ThemeMode != idv1.ThemeMode_THEME_MODE_UNSPECIFIED {
			u.Theme.ThemeMode = in.Theme.ThemeMode
		}
		u.Theme.HighContrast = in.Theme.HighContrast
		u.Theme.ReducedMotion = in.Theme.ReducedMotion
	}
	u.UpdatedAt = time.Now().UTC()
	return &u, nil
}

func dbThemeModeToProto(dbMode string) idv1.ThemeMode {
	switch dbMode {
	case "UNIFIED_ACCENT", "PER_APP":
		return idv1.ThemeMode_THEME_MODE_SYSTEM
	default:
		return idv1.ThemeMode_THEME_MODE_SYSTEM
	}
}

func protoThemeToDB(_ idv1.ThemeMode, accentHex string) string {
	if accentHex != "" {
		return "UNIFIED_ACCENT"
	}
	return "PER_APP"
}
