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
	for _, id := range []string{appID, otherAppID} {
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
	newSession := func(userID uuid.UUID, appID, platform string, activeSession, activeDevice bool) {
		t.Helper()
		deviceID := uuid.New()
		_, err := pool.Exec(ctx, `INSERT INTO devices (id, user_id, name, platform, ed25519_pub, revoked_at) VALUES ($1, $2, 'Fixture', $3, '\x'::bytea, CASE WHEN NOT $4::boolean THEN NOW() END)`, deviceID, userID, platform, activeDevice)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pool.Exec(ctx, `INSERT INTO sessions (id, user_id, device_id, app_id, refresh_token_hash, sliding_expires_at, revoked_at) VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '1 hour', CASE WHEN NOT $6::boolean THEN NOW() END)`, uuid.New(), userID, deviceID, appID, uuid.NewString(), activeSession)
		if err != nil {
			t.Fatal(err)
		}
	}
	first, second := newUser(false), newUser(false)
	newSession(first, appID, "ANDROID", true, true)
	newSession(first, appID, "ANDROID", true, true)
	newSession(second, appID, "ANDROID", true, true)
	newSession(newUser(false), appID, "LINUX", true, true)
	newSession(newUser(false), otherAppID, "ANDROID", true, true)
	newSession(newUser(false), appID, "ANDROID", true, false)
	newSession(newUser(false), appID, "ANDROID", false, true)
	newSession(newUser(true), appID, "ANDROID", true, true)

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
	if len(recipients) != 2 || !slices.Contains(recipients, first) || !slices.Contains(recipients, second) {
		t.Fatalf("unexpected notice delivery recipients: %v", recipients)
	}
	feed := ecosystem.NewPGStore(pool)
	for _, userID := range []uuid.UUID{first, second} {
		notices, err := feed.ListNotificationsSince(ctx, userID, time.Now().Add(-time.Hour), nil)
		if err != nil || len(notices) != 1 {
			t.Fatalf("expected one inbox entry, got %d: %v", len(notices), err)
		}
		if notice := notices[0]; notice.AppID != appID || notice.CollapseKey != "app-release:oxwald.ibook:android:1.2.3" || notice.DeepLink != "" || len(notice.Actions) != 0 {
			t.Fatalf("unexpected persisted inbox entry: %+v", notice)
		}
	}
	var noticeCount int
	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM notifications").Scan(&noticeCount); err != nil || noticeCount != 2 {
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
}

type releaseFixtureTransport func(*http.Request) (*http.Response, error)

func (transport releaseFixtureTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}
