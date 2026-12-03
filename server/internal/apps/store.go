package apps

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	// ErrNotFound is returned when an app or release does not exist.
	ErrNotFound = errors.New("apps: not found")
	// ErrReleaseExists is returned when a release with the same (app_id, platform, version) already exists.
	ErrReleaseExists = errors.New("apps: release version already exists")
)

// AppRecord represents an application catalog entry and OAuth client metadata.
type AppRecord struct {
	AppID            string
	Tier             idv1.AppTier
	ClientSecretHash string
	RedirectURIs     []string
	AllowedScopes    []string
	Manifest         *idv1.AppManifest
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// ReleaseRecord represents a published application release artifact.
type ReleaseRecord struct {
	ID               string
	AppID            string
	Platform         idv1.DevicePlatform
	Version          string
	BuildNumber      int64
	FilePath         string
	DownloadURL      string
	SHA256           string
	SignatureEd25519 []byte
	Changelog        string
	PublishedAt      time.Time
}

// Store defines persistence operations for apps and app releases.
type Store interface {
	ListApps(ctx context.Context, tierFilter idv1.AppTier, platformFilter idv1.DevicePlatform) ([]*AppRecord, error)
	GetApp(ctx context.Context, appID string) (*AppRecord, error)
	UpsertApp(ctx context.Context, app AppRecord) (*AppRecord, error)
	DeleteApp(ctx context.Context, appID string) error

	CreateRelease(ctx context.Context, rel ReleaseRecord) (*ReleaseRecord, error)
	ListReleases(ctx context.Context, appID string, platform idv1.DevicePlatform) ([]*ReleaseRecord, error)
}

// PGStore is a PostgreSQL-backed implementation of Store using pgxpool.Pool.
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore creates a new PGStore backed by pool.
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

func (s *PGStore) ListApps(ctx context.Context, tierFilter idv1.AppTier, platformFilter idv1.DevicePlatform) ([]*AppRecord, error) {
	if s.pool == nil {
		return nil, errors.New("apps: nil pgxpool")
	}

	q := `
		SELECT app_id, tier, client_secret_hash, redirect_uris, allowed_scopes, manifest_json, created_at, updated_at
		FROM apps
	`
	var args []any
	if tierFilter != idv1.AppTier_APP_TIER_UNSPECIFIED {
		q += ` WHERE tier = $1`
		args = append(args, tierToDB(tierFilter))
	}
	q += ` ORDER BY app_id ASC`

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("apps: list apps: %w", err)
	}
	defer rows.Close()

	var out []*AppRecord
	for rows.Next() {
		rec, err := scanAppRecord(rows)
		if err != nil {
			return nil, err
		}
		if platformFilter != idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED && !manifestSupportsPlatform(rec.Manifest, platformFilter) {
			continue
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *PGStore) GetApp(ctx context.Context, appID string) (*AppRecord, error) {
	if s.pool == nil {
		return nil, errors.New("apps: nil pgxpool")
	}

	const q = `
		SELECT app_id, tier, client_secret_hash, redirect_uris, allowed_scopes, manifest_json, created_at, updated_at
		FROM apps
		WHERE app_id = $1
	`
	rec, err := scanAppRecord(s.pool.QueryRow(ctx, q, appID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("apps: get app: %w", err)
	}
	return rec, nil
}

func (s *PGStore) UpsertApp(ctx context.Context, app AppRecord) (*AppRecord, error) {
	if s.pool == nil {
		return nil, errors.New("apps: nil pgxpool")
	}

	now := time.Now().UTC()
	manifest := &idv1.AppManifest{}
	if app.Manifest != nil {
		manifest = proto.Clone(app.Manifest).(*idv1.AppManifest)
	}
	manifest.AppId = app.AppID
	manifest.Tier = app.Tier
	manifest.UpdatedAt = timestamppb.New(now)

	manifestBytes, err := protojson.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("apps: marshal manifest_json: %w", err)
	}

	redirectURIs := app.RedirectURIs
	if redirectURIs == nil {
		redirectURIs = []string{}
	}
	allowedScopes := app.AllowedScopes
	if allowedScopes == nil {
		allowedScopes = []string{}
	}

	const q = `
		INSERT INTO apps (app_id, tier, client_secret_hash, redirect_uris, allowed_scopes, manifest_json, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $7)
		ON CONFLICT (app_id) DO UPDATE SET
			tier = EXCLUDED.tier,
			client_secret_hash = CASE WHEN EXCLUDED.client_secret_hash <> '' THEN EXCLUDED.client_secret_hash ELSE apps.client_secret_hash END,
			redirect_uris = EXCLUDED.redirect_uris,
			allowed_scopes = EXCLUDED.allowed_scopes,
			manifest_json = EXCLUDED.manifest_json,
			updated_at = EXCLUDED.updated_at
		RETURNING app_id, tier, client_secret_hash, redirect_uris, allowed_scopes, manifest_json, created_at, updated_at
	`
	return scanAppRecord(s.pool.QueryRow(ctx, q,
		app.AppID,
		tierToDB(app.Tier),
		app.ClientSecretHash,
		redirectURIs,
		allowedScopes,
		string(manifestBytes),
		now,
	))
}

func (s *PGStore) DeleteApp(ctx context.Context, appID string) error {
	if s.pool == nil {
		return errors.New("apps: nil pgxpool")
	}

	tag, err := s.pool.Exec(ctx, `DELETE FROM apps WHERE app_id = $1`, appID)
	if err != nil {
		return fmt.Errorf("apps: delete app: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PGStore) CreateRelease(ctx context.Context, rel ReleaseRecord) (*ReleaseRecord, error) {
	if s.pool == nil {
		return nil, errors.New("apps: nil pgxpool")
	}

	if rel.ID == "" {
		rel.ID = uuid.NewString()
	}
	if rel.PublishedAt.IsZero() {
		rel.PublishedAt = time.Now().UTC()
	}

	sigHex := hex.EncodeToString(rel.SignatureEd25519)

	const q = `
		INSERT INTO app_releases (id, app_id, platform, version, build_number, file_path, download_url, sha256, signature_ed25519, changelog, published_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err := s.pool.Exec(ctx, q,
		rel.ID,
		rel.AppID,
		platformToDB(rel.Platform),
		rel.Version,
		rel.BuildNumber,
		rel.FilePath,
		rel.DownloadURL,
		rel.SHA256,
		sigHex,
		rel.Changelog,
		rel.PublishedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrReleaseExists
		}
		return nil, fmt.Errorf("apps: insert release: %w", err)
	}

	cp := cloneRelease(rel)
	return &cp, nil
}

func (s *PGStore) ListReleases(ctx context.Context, appID string, platform idv1.DevicePlatform) ([]*ReleaseRecord, error) {
	if s.pool == nil {
		return nil, errors.New("apps: nil pgxpool")
	}

	q := `
		SELECT id::text, app_id, platform, version, build_number, file_path, download_url, sha256, signature_ed25519, changelog, published_at
		FROM app_releases
		WHERE app_id = $1
	`
	args := []any{appID}
	if platform != idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED {
		q += ` AND platform = $2`
		args = append(args, platformToDB(platform))
	}
	q += ` ORDER BY build_number DESC, published_at DESC`

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("apps: list releases: %w", err)
	}
	defer rows.Close()

	var out []*ReleaseRecord
	for rows.Next() {
		var (
			r           ReleaseRecord
			platformStr string
			sigHex      string
		)
		if err := rows.Scan(
			&r.ID, &r.AppID, &platformStr, &r.Version, &r.BuildNumber,
			&r.FilePath, &r.DownloadURL, &r.SHA256, &sigHex, &r.Changelog, &r.PublishedAt,
		); err != nil {
			return nil, fmt.Errorf("apps: scan release: %w", err)
		}
		r.Platform = dbToPlatform(platformStr)
		if sigHex != "" {
			if decoded, err := hex.DecodeString(sigHex); err == nil {
				r.SignatureEd25519 = decoded
			}
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAppRecord(row rowScanner) (*AppRecord, error) {
	var (
		rec         AppRecord
		tierStr     string
		manifestRaw []byte
	)
	if err := row.Scan(
		&rec.AppID,
		&tierStr,
		&rec.ClientSecretHash,
		&rec.RedirectURIs,
		&rec.AllowedScopes,
		&manifestRaw,
		&rec.CreatedAt,
		&rec.UpdatedAt,
	); err != nil {
		return nil, err
	}
	rec.Tier = dbToTier(tierStr)
	manifest := &idv1.AppManifest{}
	if len(manifestRaw) > 0 {
		_ = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(manifestRaw, manifest)
	}
	manifest.AppId = rec.AppID
	manifest.Tier = rec.Tier
	if !rec.UpdatedAt.IsZero() {
		manifest.UpdatedAt = timestamppb.New(rec.UpdatedAt)
	}
	rec.Manifest = manifest
	return &rec, nil
}

func manifestSupportsPlatform(m *idv1.AppManifest, p idv1.DevicePlatform) bool {
	if m == nil {
		return false
	}
	for _, plat := range m.GetPlatforms() {
		if plat == p {
			return true
		}
	}
	return false
}

func tierToDB(t idv1.AppTier) string {
	switch t {
	case idv1.AppTier_APP_TIER_ECOSYSTEM:
		return "ECOSYSTEM"
	default:
		return "EXTERNAL"
	}
}

func dbToTier(s string) idv1.AppTier {
	switch strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(s), "APP_TIER_")) {
	case "ECOSYSTEM":
		return idv1.AppTier_APP_TIER_ECOSYSTEM
	case "EXTERNAL":
		return idv1.AppTier_APP_TIER_EXTERNAL
	default:
		return idv1.AppTier_APP_TIER_UNSPECIFIED
	}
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

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func cloneRelease(r ReleaseRecord) ReleaseRecord {
	cp := r
	cp.SignatureEd25519 = append([]byte(nil), r.SignatureEd25519...)
	return cp
}
