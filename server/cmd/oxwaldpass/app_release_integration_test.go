package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	oxwaldauth "github.com/DesCaldnd/OxwaldApi/go/auth"
	ecosystemv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/ecosystem/v1"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/apps"
	"github.com/DesCaldnd/OxwaldPass/server/internal/ecosystem"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestAppReleaseNoticesPostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "release_test_")
	store := apps.NewPGStore(pool)
	plat := idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID
	const appID = "oxwald.ibook"
	const otherAppID = "other.app"
	const playerAppID = "oxwald.player"
	for _, id := range []string{appID, otherAppID, playerAppID, builtinPassAppID} {
		_, err := store.UpsertApp(ctx, apps.AppRecord{AppID: id, Tier: idv1.AppTier_APP_TIER_ECOSYSTEM,
			Manifest: &idv1.AppManifest{Name: id, Platforms: []idv1.DevicePlatform{plat}},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	newUser := func(disabled bool) uuid.UUID {
		t.Helper()
		id := uuid.New()
		_, err := pool.Exec(ctx, `INSERT INTO users (id, username, email, disabled_at) VALUES ($1, $2, $3, CASE WHEN $4::boolean THEN NOW() END)`, id, id.String(), id.String()+"@example.invalid", disabled)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	newDevice := func(userID uuid.UUID, platform string, active bool) uuid.UUID {
		t.Helper()
		deviceID := uuid.New()
		_, err := pool.Exec(ctx, `INSERT INTO devices (id, user_id, name, platform, ed25519_pub, revoked_at) VALUES ($1, $2, 'Fixture', $3, '\x'::bytea, CASE WHEN NOT $4::boolean THEN NOW() END)`, deviceID, userID, platform, active)
		if err != nil {
			t.Fatal(err)
		}
		return deviceID
	}
	insertSession := func(userID uuid.UUID, appID string, deviceID any, active bool) uuid.UUID {
		t.Helper()
		id := uuid.New()
		_, err := pool.Exec(ctx, `INSERT INTO sessions (id, user_id, device_id, app_id, refresh_token_hash, sliding_expires_at, revoked_at) VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '1 hour', CASE WHEN NOT $6::boolean THEN NOW() END)`, id, userID, deviceID, appID, uuid.NewString(), active)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	newSession := func(userID uuid.UUID, appID, platform string, activeSession, activeDevice bool) {
		t.Helper()
		insertSession(userID, appID, newDevice(userID, platform, activeDevice), activeSession)
	}
	first, second := newUser(false), newUser(false)
	firstDevice := newDevice(first, "ANDROID", true)
	insertSession(first, appID, firstDevice, true)
	newSession(first, appID, "ANDROID", true, true)
	newSession(second, appID, "ANDROID", true, true)
	newSession(newUser(false), appID, "LINUX", true, true)
	newSession(newUser(false), otherAppID, "ANDROID", true, true)
	newSession(newUser(false), appID, "ANDROID", true, false)
	newSession(newUser(false), appID, "ANDROID", false, true)
	newSession(newUser(true), appID, "ANDROID", true, true)
	unbound := newUser(false)
	unboundDevice := newDevice(unbound, "ANDROID", true)
	insertSession(unbound, appID, nil, true)
	insertSession(unbound, appID, nil, true)
	wrongBound := newUser(false)
	newDevice(wrongBound, "ANDROID", true)
	insertSession(wrongBound, appID, newDevice(wrongBound, "LINUX", true), true)
	revokedBound := newUser(false)
	newDevice(revokedBound, "ANDROID", true)
	insertSession(revokedBound, appID, newDevice(revokedBound, "ANDROID", false), true)
	onlyRevoked := newUser(false)
	newDevice(onlyRevoked, "ANDROID", false)
	insertSession(onlyRevoked, appID, nil, true)
	otherApp := newUser(false)
	newDevice(otherApp, "ANDROID", true)
	insertSession(otherApp, otherAppID, nil, true)
	foreignDevice := newUser(false)
	insertSession(foreignDevice, appID, newDevice(unbound, "ANDROID", true), true)
	delayed := newUser(false)
	insertSession(delayed, appID, nil, true)

	privateKey, err := rsa.GenerateKey(nil, 4096)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := apps.ParseReleaseTrust(fmt.Sprintf(`{"oxwald.ibook":{"ANDROID":{"rsa_public_key_der":%q,"download_url":"https://github.com/DesCaldnd/OxwaldIBook/releases/download/v{version}/OxwaldIBook-android.apk"}}}`, base64.StdEncoding.EncodeToString(publicKey)))
	if err != nil {
		t.Fatal(err)
	}
	var recipients []uuid.UUID
	digest := sha256.Sum256([]byte("synthetic release fixture"))
	signedDigest := sha256.Sum256(digest[:])
	signature, err := rsa.SignPKCS1v15(nil, privateKey, crypto.SHA256, signedDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	const apkURL = "https://github.com/DesCaldnd/OxwaldIBook/releases/download/v1.2.3/OxwaldIBook-android.apk"
	signatureFetches := 0
	svc := apps.NewService(store, apps.WithReleaseTrust(trust, func(context.Context) bool { return true }),
		apps.WithReleaseSignatureTransport(releaseFixtureTransport(func(request *http.Request) (*http.Response, error) {
			signatureFetches++
			if request.URL.String() != apkURL+".sig" {
				return nil, fmt.Errorf("unexpected fixture URL")
			}
			return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(signature)), Body: io.NopCloser(bytes.NewReader(signature))}, nil
		})),
		apps.WithReleaseNoticeDelivery(func(_ context.Context, notice apps.ReleaseNotice) { recipients = append(recipients, notice.UserID) }))
	owner := oxwaldauth.WithPrincipal(ctx, &oxwaldauth.AuthPrincipal{UserID: first.String(), AppID: appID, AppTier: oxwaldauth.TierEcosystem})
	req := &idv1.PublishReleaseRequest{Release: &idv1.AppRelease{
		AppId: appID, Platform: plat, Version: "1.2.3", BuildNumber: 23,
		DownloadUrl: apkURL, Sha256: hex.EncodeToString(digest[:]),
	}}
	original, err := svc.PublishRelease(owner, req)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := svc.PublishRelease(owner, req)
	if err != nil || !proto.Equal(retry, original) {
		t.Fatalf("idempotent retry differed: %v", err)
	}
	updates, err := svc.CheckUpdates(owner, &idv1.CheckUpdatesRequest{Installed: []*idv1.InstalledAppVersion{{AppId: appID, Platform: plat}}})
	if err != nil || len(updates.GetAvailableUpdates()) != 1 || len(updates.GetAvailableUpdates()[0].GetSignatureEd25519()) != 0 || signatureFetches != 1 {
		t.Fatalf("expected trusted update from persisted RSA signature (requests %d): %v", signatureFetches, err)
	}
	if len(recipients) != 3 || !slices.Contains(recipients, first) || !slices.Contains(recipients, second) || !slices.Contains(recipients, unbound) {
		t.Fatalf("unexpected notice delivery recipients: %v", recipients)
	}
	newDevice(delayed, "ANDROID", true)
	if inserted, err := svc.ReconcileIBookReleaseNotices(ctx, "1.2.3"); err != nil || inserted != 1 {
		t.Fatalf("trusted backfill inserted %d notices: %v", inserted, err)
	}
	if inserted, err := svc.ReconcileIBookReleaseNotices(ctx, "1.2.3"); err != nil || inserted != 0 {
		t.Fatalf("duplicate backfill inserted %d notices: %v", inserted, err)
	}
	if _, err := svc.ReconcileIBookReleaseNotices(ctx, "1.2.4"); status.Code(err) != codes.NotFound {
		t.Fatalf("unpublished reconciliation returned: %v", err)
	}
	if len(recipients) != 4 || !slices.Contains(recipients, delayed) || signatureFetches != 1 {
		t.Fatalf("backfill did not reuse stored signature or deliver exactly once: %v", recipients)
	}
	feed := ecosystem.NewPGStore(pool)
	setPushTopic := func(sessionID uuid.UUID, topic string) {
		t.Helper()
		if _, err := pool.Exec(ctx, "UPDATE sessions SET release_fcm_token = $2 WHERE id = $1", sessionID, topic); err != nil {
			t.Fatal(err)
		}
	}
	const boundTopic = "upBoundDevice1"
	const fallbackTopic = "upFallbackDev1"
	setPushTopic(insertSession(first, builtinPassAppID, firstDevice, true), boundTopic)
	setPushTopic(insertSession(first, builtinPassAppID, newDevice(first, "ANDROID", true), true), "upOtherDevice1")
	setPushTopic(insertSession(first, builtinPassAppID, firstDevice, false), "upRevokedSess1")
	setPushTopic(insertSession(unbound, builtinPassAppID, unboundDevice, true), fallbackTopic)
	for userID, wantTopic := range map[uuid.UUID]string{first: boundTopic, unbound: fallbackTopic} {
		got, err := feed.ListUserReleasePushSubscriptions(ctx, userID, appID)
		if err != nil || len(got) != 1 || got[0].Token != wantTopic {
			t.Fatalf("release subscription mismatch: %v %v", got, err)
		}
	}
	insertSession(unbound, otherAppID, nil, true)
	if got, err := feed.ListUserReleasePushSubscriptions(ctx, unbound, otherAppID); err != nil || len(got) != 0 {
		t.Fatalf("unbound other-app session must not enable release pushes: %v %v", got, err)
	}
	for _, fixture := range []struct {
		name          string
		platform      string
		activeDevice  bool
		activeSession bool
		foreignDevice bool
		want          int
	}{
		{name: "active Android Player on a separate device", platform: "ANDROID", activeDevice: true, activeSession: true, want: 1},
		{name: "no Player session"},
		{name: "unbound Player", activeSession: true},
		{name: "Linux Player", platform: "LINUX", activeDevice: true, activeSession: true},
		{name: "revoked Player device", platform: "ANDROID", activeSession: true},
		{name: "revoked Player session", platform: "ANDROID", activeDevice: true},
		{name: "different account's Player device", platform: "ANDROID", activeDevice: true, activeSession: true, foreignDevice: true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			userID := newUser(false)
			passDevice := newDevice(userID, "ANDROID", true)
			setPushTopic(insertSession(userID, builtinPassAppID, passDevice, true), boundTopic)
			setPushTopic(insertSession(userID, builtinPassAppID, newDevice(userID, "ANDROID", false), true), "upRevokedDevice1")
			setPushTopic(insertSession(userID, builtinPassAppID, newDevice(userID, "ANDROID", true), false), "upRevokedSess1")
			var playerDevice any
			if fixture.platform != "" {
				owner := userID
				if fixture.foreignDevice {
					owner = newUser(false)
				}
				playerDevice = newDevice(owner, fixture.platform, fixture.activeDevice)
			}
			if fixture.platform != "" || fixture.activeSession {
				insertSession(userID, playerAppID, playerDevice, fixture.activeSession)
			}
			got, err := feed.ListUserReleasePushSubscriptions(ctx, userID, playerAppID)
			if err != nil || len(got) != fixture.want || (len(got) == 1 && got[0].Token != boundTopic) {
				t.Fatalf("expected %d Player release subscription(s), got %v (%v)", fixture.want, got, err)
			}
		})
	}
	for _, userID := range []uuid.UUID{first, second, unbound, delayed} {
		notices, err := feed.ListNotificationsSince(ctx, userID, time.Now().Add(-time.Hour), nil)
		if err != nil || len(notices) != 1 {
			t.Fatalf("expected one inbox entry, got %d: %v", len(notices), err)
		}
		if notice := notices[0]; notice.AppID != appID || notice.CollapseKey != "app-release:oxwald.ibook:android:1.2.3" || notice.DeepLink != "" || len(notice.Actions) != 0 {
			t.Fatalf("unexpected persisted inbox entry: %+v", notice)
		}
	}
	var noticeCount int
	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM notifications").Scan(&noticeCount); err != nil || noticeCount != 4 {
		t.Fatalf("incorrect total number of notices: %d (%v)", noticeCount, err)
	}
	notify := ecosystem.NewNotifyService(feed)
	caller := ecosystem.WithCaller(ctx, ecosystem.Caller{UserID: first, AppID: appID, Tier: ecosystem.TierEcosystem})
	_, err = notify.PushNotification(caller, &ecosystemv1.PushNotificationRequest{
		Title: "Fixture forged release", CollapseKey: "app-release:oxwald.ibook:android:1.2.3",
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("regular clients must not publish release notices: %v", err)
	}
	if _, err := pool.Exec(ctx, "UPDATE app_releases SET rsa_signature = $1 WHERE app_id = $2", make([]byte, 512), appID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReconcileIBookReleaseNotices(ctx, "1.2.3"); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("reconciliation accepted a damaged stored signature: %v", err)
	}
}

type releaseFixtureTransport func(*http.Request) (*http.Response, error)

func (transport releaseFixtureTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}
