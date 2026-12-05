package apps

import (
	"context"
	"errors"
	"fmt"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/jackc/pgx/v5"
)

// RecordPassAndroidReleaseNotices records each forward release from the built-in
// updater once, across server restarts and replicas.
func (s *PGStore) RecordPassAndroidReleaseNotices(ctx context.Context, version string) ([]ReleaseNotice, error) {
	const appID = "oxwald-pass"
	parsed, err := ParseSemVer(version)
	if err != nil || version != fmt.Sprintf("%d.%d.%d", parsed.Major, parsed.Minor, parsed.Patch) {
		return nil, errors.New("apps: expected stable OxwaldPass version")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var lockedApp string
	if err := tx.QueryRow(ctx, "SELECT app_id FROM apps WHERE app_id = $1 FOR UPDATE", appID).Scan(&lockedApp); err != nil {
		return nil, err
	}
	var previous string
	err = tx.QueryRow(ctx, "SELECT version FROM pass_android_release_notice").Scan(&previous)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if previous != "" && CompareSemVer(version, previous) <= 0 {
		return nil, nil
	}

	notices, err := insertReleaseNotices(ctx, tx, ReleaseRecord{
		AppID: appID, Platform: idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID, Version: version,
	}, "OxwaldPass", time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO pass_android_release_notice (version) VALUES ($1)
		ON CONFLICT (singleton) DO UPDATE SET version = EXCLUDED.version
	`, version); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return notices, nil
}
