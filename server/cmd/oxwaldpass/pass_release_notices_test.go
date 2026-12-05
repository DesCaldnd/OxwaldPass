package main

import (
	"testing"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/apps"
	"github.com/google/uuid"
)

func TestPassAndroidReleaseNoticesPostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "pass_release_test_")
	if err := ensureBuiltinPassApp(ctx, pool, publicIssuer); err != nil {
		t.Fatal(err)
	}
	store := apps.NewPGStore(pool)

	newSubscriber := func(platform string, revoked bool) uuid.UUID {
		t.Helper()
		userID, deviceID := uuid.New(), uuid.New()
		if _, err := pool.Exec(ctx, "INSERT INTO users (id, username, email) VALUES ($1, $2, $3)",
			userID, userID.String(), userID.String()+"@example.invalid"); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO devices (id, user_id, name, platform, ed25519_pub, revoked_at)
			VALUES ($1, $2, 'Fixture', $3, ''::bytea, CASE WHEN $4::boolean THEN NOW() END)
		`, deviceID, userID, platform, revoked); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `
			INSERT INTO sessions (id, user_id, device_id, app_id, refresh_token_hash, sliding_expires_at)
			VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '1 hour')
		`, uuid.New(), userID, deviceID, builtinPassAppID, uuid.NewString()); err != nil {
			t.Fatal(err)
		}
		return userID
	}
	android := newSubscriber("ANDROID", false)
	newSubscriber("LINUX", false)
	newSubscriber("ANDROID", true)

	type result struct {
		notices []apps.ReleaseNotice
		err     error
	}
	responses := make(chan result, 2)
	for range 2 {
		go func() {
			notices, err := store.RecordPassAndroidReleaseNotices(ctx, "0.1.10")
			responses <- result{notices: notices, err: err}
		}()
	}
	var notices []apps.ReleaseNotice
	for range 2 {
		response := <-responses
		if response.err != nil {
			t.Fatal(response.err)
		}
		notices = append(notices, response.notices...)
	}
	if len(notices) != 1 || notices[0].UserID != android ||
		notices[0].Platform != idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID ||
		notices[0].CollapseKey != "app-release:oxwald-pass:android:0.1.10" {
		t.Fatalf("unexpected notice delivery: %+v", notices)
	}

	newSubscriber("ANDROID", false)
	for _, version := range []string{"0.1.9", "0.1.10"} {
		if notices, err := store.RecordPassAndroidReleaseNotices(ctx, version); err != nil || len(notices) != 0 {
			t.Fatalf("retry or rollback %s inserted %d notices: %v", version, len(notices), err)
		}
	}
	if notices, err := store.RecordPassAndroidReleaseNotices(ctx, "0.1.11"); err != nil || len(notices) != 2 {
		t.Fatalf("next release inserted %d notices: %v", len(notices), err)
	}

	var count int
	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM notifications WHERE app_id = $1", builtinPassAppID).Scan(&count); err != nil || count != 3 {
		t.Fatalf("unexpected persisted notice count: %d (%v)", count, err)
	}
}
