package main

import (
	"errors"
	"testing"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/devices"
	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
)

func TestAccountSettingsPostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "account_test_")
	cfg, err := config.LoadFrom(func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureBuiltinPassApp(ctx, pool, cfg.IssuerURL); err != nil {
		t.Fatal(err)
	}
	keys := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := keys.LoadOrInit(ctx); err != nil {
		t.Fatal(err)
	}
	adapter := &webAdapter{
		pool: pool, cfg: cfg, oidcStore: oidc.NewPGStore(pool),
		jwtMgr: auth.NewJWTManager(keys, cfg.IssuerURL, cfg.AccessTokenTTL()),
	}
	const currentPassword = "test password"
	const newPassword = "new test password"
	hash, err := auth.HashPassword(currentPassword)
	if err != nil {
		t.Fatal(err)
	}
	userID, otherID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `
		INSERT INTO users (id, username, email, password_hash, email_verified_at)
		VALUES ($1, 'account', 'account@example.invalid', $3, NOW()),
		       ($2, 'other', 'other@example.invalid', $3, NOW())
	`, userID, otherID, hash); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ChangePassword(ctx, userID.String(), "wrong", newPassword); !errors.Is(err, web.ErrInvalidPassword) {
		t.Fatalf("wrong current password: %v", err)
	}
	if err := adapter.ChangePassword(ctx, userID.String(), currentPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.verifyWebCredentials(ctx, "account", currentPassword, ""); !errors.Is(err, web.ErrUnauthorized) {
		t.Fatalf("old password still accepted: %v", err)
	}
	if err := adapter.ChangeEmail(ctx, userID.String(), newPassword, "OTHER@example.invalid"); !errors.Is(err, web.ErrConflict) {
		t.Fatalf("duplicate email: %v", err)
	}
	if err := adapter.ChangeEmail(ctx, userID.String(), newPassword, "New@example.invalid"); err != nil {
		t.Fatal(err)
	}
	var verified bool
	if err := pool.QueryRow(ctx, "SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1", userID).Scan(&verified); err != nil || verified {
		t.Fatalf("changed email must be unverified: %t, %v", verified, err)
	}
	user, err := adapter.verifyWebCredentials(ctx, "new@example.invalid", newPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	session, err := adapter.issueWebSessionTokens(ctx, userID, *user, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	deviceID, otherDeviceID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `
		INSERT INTO devices (id, user_id, name, platform, ed25519_pub)
		VALUES ($1, $2, 'Android', 'ANDROID', $5), ($3, $4, 'Other', 'ANDROID', $5)
	`, deviceID, userID, otherDeviceID, otherID, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err := adapter.BindSessionDevice(ctx, userID.String(), session.SessionID, otherDeviceID.String()); !errors.Is(err, web.ErrForbidden) {
		t.Fatalf("bound another user's device: %v", err)
	}
	const token = "test:registration-token"
	if err := adapter.SetSessionReleasePushToken(ctx, userID.String(), session.SessionID, token); !errors.Is(err, web.ErrUnavailable) {
		t.Fatalf("registered while Firebase is disabled: %v", err)
	}
	adapter.cfg.FirebaseProjectID = "test-firebase-project"
	if err := adapter.SetSessionReleasePushToken(ctx, userID.String(), session.SessionID, token); !errors.Is(err, web.ErrForbidden) {
		t.Fatalf("registered token without a bound device: %v", err)
	}
	for range 2 {
		if err := adapter.BindSessionDevice(ctx, userID.String(), session.SessionID, deviceID.String()); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.SetSessionReleasePushToken(ctx, userID.String(), session.SessionID, token); err != nil {
		t.Fatal(err)
	}
	if err := adapter.SetSessionReleasePushToken(ctx, otherID.String(), session.SessionID, ""); !errors.Is(err, web.ErrForbidden) {
		t.Fatalf("could clear another user's subscription: %v", err)
	}
	feed := ecosystem.NewPGStore(pool)
	if topics, err := feed.ListUserReleasePushSubscriptions(ctx, userID, builtinPassAppID); err != nil || len(topics) != 1 || topics[0].Token != token {
		t.Fatalf("expected one Android subscription: %v %v", topics, err)
	}
	if err := adapter.SetSessionReleasePushToken(ctx, userID.String(), session.SessionID, "malformed token"); !errors.Is(err, web.ErrInvalidInput) {
		t.Fatalf("accepted malformed token: %v", err)
	}
	subscriptions, err := feed.ListUserReleasePushSubscriptions(ctx, userID, builtinPassAppID)
	if err != nil || len(subscriptions) != 1 {
		t.Fatalf("expected one Android subscription: %v %v", subscriptions, err)
	}
	const rotated = "test:rotated-registration-token"
	if err := adapter.SetSessionReleasePushToken(ctx, userID.String(), session.SessionID, rotated); err != nil {
		t.Fatal(err)
	}
	if err := feed.ClearReleasePushSubscription(ctx, subscriptions[0]); err != nil {
		t.Fatal(err)
	}
	if got, err := feed.ListUserReleasePushSubscriptions(ctx, userID, builtinPassAppID); err != nil || len(got) != 1 || got[0].Token != rotated {
		t.Fatalf("stale FCM response removed the new token: %v %v", got, err)
	}
	if err := adapter.SetSessionReleasePushToken(ctx, userID.String(), session.SessionID, ""); err != nil {
		t.Fatal(err)
	}
	if topics, err := feed.ListUserReleasePushSubscriptions(ctx, userID, builtinPassAppID); err != nil || len(topics) != 0 {
		t.Fatalf("cleared subscription remains active: %v %v", topics, err)
	}
	if err := adapter.SetSessionReleasePushToken(ctx, userID.String(), session.SessionID, token); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE devices SET revoked_at = NOW() WHERE id = $1", deviceID); err != nil {
		t.Fatal(err)
	}
	if topics, err := feed.ListUserReleasePushSubscriptions(ctx, userID, builtinPassAppID); err != nil || len(topics) != 0 {
		t.Fatalf("revoked device subscription remains active: %v %v", topics, err)
	}
	if _, _, err := adapter.AuthenticateToken(ctx, session.AccessToken); !errors.Is(err, web.ErrUnauthorized) {
		t.Fatalf("session for a revoked device is still accepted: %v", err)
	}
}

func TestDeviceRegistrationRetriesPostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "device_retry_test_")
	store := devices.NewPGStore(pool)
	userID := uuid.New()
	if _, err := pool.Exec(ctx, "INSERT INTO users (id, username, email) VALUES ($1, 'device-test', 'device@example.invalid')", userID); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	input := devices.Device{
		UserID: userID.String(), Name: "Android", Ed25519Pub: make([]byte, 32),
		Platform: idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID, CreatedAt: now, LastSeenAt: now,
	}
	type result struct {
		device *devices.Device
		err    error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			attempt := input
			attempt.ID = uuid.NewString()
			registered, err := store.Create(ctx, attempt)
			results <- result{registered, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil || second.err != nil {
		t.Fatalf("concurrent registration: %v, %v", first.err, second.err)
	}
	if first.device.ID != second.device.ID {
		t.Fatalf("registrations returned different device IDs: %s, %s", first.device.ID, second.device.ID)
	}
	if _, err := store.Revoke(ctx, first.device.ID, now); err != nil {
		t.Fatal(err)
	}
	input.ID = uuid.NewString()
	retried, err := store.Create(ctx, input)
	if err != nil || retried.ID != first.device.ID || retried.RevokedAt == nil {
		t.Fatalf("retry must retain the revoked device: %+v, %v", retried, err)
	}
}
