package apps

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/storage"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type memAppsStore struct {
	mu       sync.RWMutex
	apps     map[string]*AppRecord
	releases map[string][]*ReleaseRecord // appID -> releases
	users    map[releaseTarget][]uuid.UUID
}

func newMemAppsStore() *memAppsStore {
	return &memAppsStore{
		apps:     make(map[string]*AppRecord),
		releases: make(map[string][]*ReleaseRecord),
	}
}

func (m *memAppsStore) ListApps(_ context.Context, tierFilter idv1.AppTier, platformFilter idv1.DevicePlatform) ([]*AppRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*AppRecord
	for _, a := range m.apps {
		if tierFilter != idv1.AppTier_APP_TIER_UNSPECIFIED && a.Tier != tierFilter {
			continue
		}
		if platformFilter != idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED && !manifestSupportsPlatform(a.Manifest, platformFilter) {
			continue
		}
		cp := *a
		cp.Manifest = proto.Clone(a.Manifest).(*idv1.AppManifest)
		out = append(out, &cp)
	}
	return out, nil
}

func (m *memAppsStore) GetApp(_ context.Context, appID string) (*AppRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.apps[appID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *a
	cp.Manifest = proto.Clone(a.Manifest).(*idv1.AppManifest)
	return &cp, nil
}

func (m *memAppsStore) UpsertApp(_ context.Context, app AppRecord) (*AppRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	manifest := &idv1.AppManifest{}
	if app.Manifest != nil {
		manifest = proto.Clone(app.Manifest).(*idv1.AppManifest)
	}
	manifest.AppId = app.AppID
	manifest.Tier = app.Tier
	manifest.UpdatedAt = timestamppb.New(now)

	rec := &AppRecord{
		AppID:            app.AppID,
		Tier:             app.Tier,
		ClientSecretHash: app.ClientSecretHash,
		RedirectURIs:     append([]string(nil), app.RedirectURIs...),
		AllowedScopes:    append([]string(nil), app.AllowedScopes...),
		Manifest:         manifest,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	m.apps[app.AppID] = rec
	cp := *rec
	cp.Manifest = proto.Clone(manifest).(*idv1.AppManifest)
	return &cp, nil
}

func (m *memAppsStore) DeleteApp(_ context.Context, appID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.apps[appID]; !ok {
		return ErrNotFound
	}
	delete(m.apps, appID)
	delete(m.releases, appID)
	return nil
}

func (m *memAppsStore) CreateRelease(_ context.Context, rel ReleaseRecord, _ string, putArtifact func() error) (*ReleaseRecord, []ReleaseNotice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var targetReleases []*ReleaseRecord
	for _, existing := range m.releases[rel.AppID] {
		if existing.Platform == rel.Platform {
			targetReleases = append(targetReleases, existing)
		}
	}
	if same, err := checkReleaseOrder(targetReleases, rel); same != nil || err != nil {
		return same, nil, err
	}
	if putArtifact != nil {
		if err := putArtifact(); err != nil {
			return nil, nil, err
		}
	}
	cp := cloneRelease(rel)
	m.releases[rel.AppID] = append(m.releases[rel.AppID], &cp)
	out := cloneRelease(cp)
	var notices []ReleaseNotice
	for _, user := range m.users[releaseTarget{rel.AppID, rel.Platform}] {
		notices = append(notices, ReleaseNotice{UserID: user, AppID: rel.AppID})
	}
	return &out, notices, nil
}

func (m *memAppsStore) ListReleases(_ context.Context, appID string, platform idv1.DevicePlatform) ([]*ReleaseRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*ReleaseRecord
	for _, r := range m.releases[appID] {
		if platform != idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED && r.Platform != platform {
			continue
		}
		cp := cloneRelease(*r)
		out = append(out, &cp)
	}
	return out, nil
}

func ctxWithTier(tier auth.AppTier) context.Context {
	return auth.WithPrincipal(context.Background(), &auth.AuthPrincipal{
		UserID:  "admin-1",
		AppID:   "oxwald-hub",
		AppTier: tier,
	})
}

func TestCompareSemVer(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"v1.2.3", "1.2.3", 0},
		{"1.2.10", "1.2.2", 1},
		{"2.0.0", "1.9.9", 1},
		{"1.2.3-beta.1", "1.2.3", -1},
		{"1.2.3-beta.2", "1.2.3-beta.10", -1},
		{"1.2.3-alpha", "1.2.3-beta", -1},
	}
	for _, tc := range cases {
		if got := CompareSemVer(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareSemVer(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestParseSemVerRejectsMalformedVersions(t *testing.T) {
	for _, value := range []string{"1.2", "01.2.3", "1.2.3-01", "1.2.3-rc..1", "1.2.3+", "1.2.3+foo/bar"} {
		if _, err := ParseSemVer(value); err == nil {
			t.Errorf("unexpectedly accepted %q", value)
		}
	}
}

func TestParseReleaseTrustRejectsUnsafeConfiguration(t *testing.T) {
	key, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct{ key, source string }{
		{"bad-key", "https://example.test/{version}/app.apk"},
		{base64.StdEncoding.EncodeToString(key), "http://example.test/{version}/app.apk"},
		{base64.StdEncoding.EncodeToString(key), "https://{version}.example.test/app.apk"},
		{base64.StdEncoding.EncodeToString(key), "https://example.test/{version}/app.apk?token=x"},
		{base64.StdEncoding.EncodeToString(key), "https://user@example.test/{version}/app.apk"},
	} {
		raw := fmt.Sprintf(`{"oxwald-hub":{"ANDROID":{"ed25519_public_key":%q,"download_url":%q}}}`, candidate.key, candidate.source)
		if _, err := ParseReleaseTrust(raw); err == nil {
			t.Errorf("unexpectedly accepted %q", candidate.source)
		}
	}
}

func TestAppsCRUDAndTierEnforcement(t *testing.T) {
	store := newMemAppsStore()
	svc := NewService(store)

	// Admin CRUD: Upsert ECOSYSTEM and EXTERNAL apps.
	_, err := svc.UpsertApp(context.Background(), AppRecord{
		AppID: "oxwald-hub",
		Tier:  idv1.AppTier_APP_TIER_ECOSYSTEM,
		Manifest: &idv1.AppManifest{
			Name:      "Oxwald Hub",
			AccentHex: "#3B82F6",
			Platforms: []idv1.DevicePlatform{
				idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID,
				idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
			},
		},
	})
	if err != nil {
		t.Fatalf("UpsertApp ecosystem failed: %v", err)
	}
	_, err = svc.UpsertApp(context.Background(), AppRecord{
		AppID: "grafana",
		Tier:  idv1.AppTier_APP_TIER_EXTERNAL,
		Manifest: &idv1.AppManifest{
			Name:      "Grafana",
			Platforms: []idv1.DevicePlatform{idv1.DevicePlatform_DEVICE_PLATFORM_WEB},
		},
	})
	if err != nil {
		t.Fatalf("UpsertApp external failed: %v", err)
	}

	// ListApps with tier filter.
	listResp, err := svc.ListApps(ctxWithTier(auth.TierEcosystem), &idv1.ListAppsRequest{
		TierFilter: idv1.AppTier_APP_TIER_ECOSYSTEM,
	})
	if err != nil || len(listResp.GetApps()) != 1 || listResp.GetApps()[0].GetAppId() != "oxwald-hub" {
		t.Fatalf("unexpected ListApps response: %+v (err=%v)", listResp, err)
	}

	// GetAppManifest works.
	manResp, err := svc.GetAppManifest(ctxWithTier(auth.TierExternal), &idv1.GetAppManifestRequest{AppId: "oxwald-hub"})
	if err != nil || manResp.GetManifest().GetName() != "Oxwald Hub" {
		t.Fatalf("unexpected GetAppManifest response: %+v (err=%v)", manResp, err)
	}

	// EXTERNAL tier cannot call PublishRelease or CheckUpdates.
	sha := strings.Repeat("a", 64)
	_, err = svc.PublishRelease(ctxWithTier(auth.TierExternal), &idv1.PublishReleaseRequest{
		Release: &idv1.AppRelease{
			AppId:       "oxwald-hub",
			Platform:    idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID,
			Version:     "1.0.0",
			BuildNumber: 100,
			DownloadUrl: "https://github.com/DesCaldnd/OxwaldHub/releases/download/v1.0.0/app.apk",
			Sha256:      sha,
		},
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for EXTERNAL PublishRelease, got %v", err)
	}

	_, err = svc.CheckUpdates(ctxWithTier(auth.TierExternal), &idv1.CheckUpdatesRequest{})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for EXTERNAL CheckUpdates, got %v", err)
	}

	// DeleteApp works.
	if err := svc.DeleteApp(context.Background(), "grafana"); err != nil {
		t.Fatalf("DeleteApp failed: %v", err)
	}
	if _, err := svc.GetAppManifest(ctxWithTier(auth.TierEcosystem), &idv1.GetAppManifestRequest{AppId: "grafana"}); status.Code(err) != codes.NotFound {
		t.Fatalf("expected NotFound after DeleteApp, got %v", err)
	}
}

func TestPublishReleaseCheckUpdatesAndBlobStore(t *testing.T) {
	store := newMemAppsStore()
	blobs, err := storage.NewLocalHDDStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalHDDStore failed: %v", err)
	}
	key, trust := releaseFixture(t, "WINDOWS", "https://oxwald.ru/pass/files/releases/oxwald-hub/windows/{version}/oxwald-hub.exe")
	svc := NewService(store, WithBlobStore(blobs, "https://oxwald.ru/pass/files"), WithReleaseTrust(trust, func(context.Context) bool { return true }))

	if _, err := svc.UpsertApp(context.Background(), AppRecord{
		AppID: "oxwald-hub",
		Tier:  idv1.AppTier_APP_TIER_ECOSYSTEM,
		Manifest: &idv1.AppManifest{
			Name:      "Oxwald Hub",
			Platforms: []idv1.DevicePlatform{idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS},
		},
	}); err != nil {
		t.Fatalf("UpsertApp failed: %v", err)
	}

	// 1. Publish v1.0.0 metadata for the configured source.
	sha1 := strings.Repeat("1", 64)
	if _, err := svc.PublishRelease(ctxWithTier(auth.TierEcosystem), &idv1.PublishReleaseRequest{
		Release: &idv1.AppRelease{
			AppId:            "oxwald-hub",
			Platform:         idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
			Version:          "1.0.0",
			BuildNumber:      100,
			DownloadUrl:      "https://oxwald.ru/pass/files/releases/oxwald-hub/windows/1.0.0/oxwald-hub.exe",
			Sha256:           sha1,
			SignatureEd25519: signReleaseDigest(t, key, sha1),
			Changelog:        "Initial release",
		},
	}); err != nil {
		t.Fatalf("PublishRelease v1.0.0 failed: %v", err)
	}

	// 2. Publish v1.1.0 with binary artifact stored in LocalHDDStore.
	payload := []byte("oxwald-hub-v1.1.0-binary-content")
	expectedSum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(expectedSum[:])

	rel2, err := svc.PublishReleaseWithArtifact(ctxWithTier(auth.TierEcosystem), &idv1.AppRelease{
		AppId:            "oxwald-hub",
		Platform:         idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
		Version:          "1.1.0",
		BuildNumber:      110,
		Sha256:           expectedHex,
		SignatureEd25519: signReleaseDigest(t, key, expectedHex),
		Changelog:        "Added RAID1 binary storage",
	}, bytes.NewReader(payload), "oxwald-hub.exe")
	if err != nil {
		t.Fatalf("PublishReleaseWithArtifact v1.1.0 failed: %v", err)
	}
	if rel2.GetSha256() != expectedHex {
		t.Fatalf("expected computed sha256 %q, got %q", expectedHex, rel2.GetSha256())
	}
	if !strings.HasPrefix(rel2.GetDownloadUrl(), "https://oxwald.ru/pass/files/releases/oxwald-hub/windows/1.1.0/") {
		t.Fatalf("unexpected blob download_url: %q", rel2.GetDownloadUrl())
	}

	// Verify blob was actually persisted on disk.
	rc, err := blobs.Get(context.Background(), "releases/oxwald-hub/windows/1.1.0/oxwald-hub.exe")
	if err != nil {
		t.Fatalf("blobs.Get failed: %v", err)
	}
	gotBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("stored blob content mismatch")
	}

	// 3. CheckUpdates returns v1.1.0 for client on build 100, and nothing for build 110.
	updResp, err := svc.CheckUpdates(ctxWithTier(auth.TierEcosystem), &idv1.CheckUpdatesRequest{
		Installed: []*idv1.InstalledAppVersion{
			{
				AppId:              "oxwald-hub",
				Platform:           idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
				CurrentBuildNumber: 100,
			},
		},
	})
	if err != nil {
		t.Fatalf("CheckUpdates failed: %v", err)
	}
	if len(updResp.GetAvailableUpdates()) != 1 || updResp.GetAvailableUpdates()[0].GetVersion() != "1.1.0" {
		t.Fatalf("expected v1.1.0 update, got %+v", updResp.GetAvailableUpdates())
	}

	upToDate, err := svc.CheckUpdates(ctxWithTier(auth.TierEcosystem), &idv1.CheckUpdatesRequest{
		Installed: []*idv1.InstalledAppVersion{
			{
				AppId:              "oxwald-hub",
				Platform:           idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
				CurrentBuildNumber: 110,
			},
		},
	})
	if err != nil || len(upToDate.GetAvailableUpdates()) != 0 {
		t.Fatalf("expected 0 updates when up-to-date, got %+v (err=%v)", upToDate.GetAvailableUpdates(), err)
	}

	// 4. CheckUpdateByVersion does not offer a same-build update.
	verUpd, hasUpdate, err := svc.CheckUpdateByVersion(
		ctxWithTier(auth.TierEcosystem),
		"oxwald-hub",
		idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
		"1.1.0-beta.1",
		110,
	)
	if err != nil || hasUpdate || verUpd != nil {
		t.Fatalf("expected no Android-incompatible same-build update, got hasUpdate=%v rel=%+v err=%v", hasUpdate, verUpd, err)
	}

	// 5. ListReleases returns both releases.
	rels, err := svc.ListReleases(context.Background(), "oxwald-hub", idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS)
	if err != nil || len(rels) != 2 {
		t.Fatalf("expected 2 releases, got %d (err=%v)", len(rels), err)
	}
}

func releaseFixture(t *testing.T, platform, source string) (ed25519.PrivateKey, ReleaseTrust) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := ParseReleaseTrust(fmt.Sprintf(`{"oxwald-hub":{%q:{"ed25519_public_key":%q,"download_url":%q}}}`, platform, base64.StdEncoding.EncodeToString(public), source))
	if err != nil {
		t.Fatal(err)
	}
	return private, trust
}

func signReleaseDigest(t *testing.T, key ed25519.PrivateKey, sha string) []byte {
	t.Helper()
	digest, err := hex.DecodeString(sha)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(key, digest)
}

func TestPublishReleaseTrustAndIdempotentDelivery(t *testing.T) {
	appID, platform := "oxwald-hub", idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID
	first, second, unrelated := uuid.New(), uuid.New(), uuid.New()
	store := newMemAppsStore()
	store.users = map[releaseTarget][]uuid.UUID{
		{appID, platform}: {first, second},
		{appID, idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS}: {unrelated},
	}
	const source = "https://github.com/DesCaldnd/OxwaldIBook/releases/download/v{version}/OxwaldIBook-android.apk"
	key, trust := releaseFixture(t, "ANDROID", source)
	var delivered []uuid.UUID
	svc := NewService(store,
		WithReleaseTrust(trust, func(ctx context.Context) bool {
			p, ok := auth.FromContext(ctx)
			return ok && p.UserID == "admin-1"
		}),
		WithReleaseNoticeDelivery(func(_ context.Context, notice ReleaseNotice) {
			delivered = append(delivered, notice.UserID)
		}),
	)
	_, err := svc.UpsertApp(context.Background(), AppRecord{
		AppID: appID, Tier: idv1.AppTier_APP_TIER_ECOSYSTEM,
		Manifest: &idv1.AppManifest{Platforms: []idv1.DevicePlatform{platform}},
	})
	if err != nil {
		t.Fatal(err)
	}

	makeRelease := func(version string, build int64) *idv1.AppRelease {
		sha := strings.Repeat("d0", 32)
		return &idv1.AppRelease{AppId: appID, Platform: platform, Version: version, BuildNumber: build,
			Sha256: sha, SignatureEd25519: signReleaseDigest(t, key, sha),
			DownloadUrl: strings.ReplaceAll(source, "{version}", version),
		}
	}
	owner := ctxWithTier(auth.TierEcosystem)
	member := auth.WithPrincipal(context.Background(), &auth.AuthPrincipal{UserID: "reader", AppID: appID, AppTier: auth.TierEcosystem})
	wrongApp := auth.WithPrincipal(context.Background(), &auth.AuthPrincipal{UserID: "admin-1", AppID: "another-app", AppTier: auth.TierEcosystem})
	publish := func(ctx context.Context, release *idv1.AppRelease) (*idv1.AppRelease, error) {
		response, err := svc.PublishRelease(ctx, &idv1.PublishReleaseRequest{Release: release})
		return response.GetRelease(), err
	}
	for _, ctx := range []context.Context{member, wrongApp} {
		if _, err := publish(ctx, makeRelease("1.2.0", 3)); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("unapproved publication: %v", err)
		}
	}
	bad := makeRelease("1.2.0", 3)
	bad.SignatureEd25519[0] ^= 0xff
	if _, err := publish(owner, bad); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid signature: %v", err)
	}
	bad = makeRelease("1.2.0", 3)
	bad.DownloadUrl = "https://example.test/other.apk"
	if _, err := publish(owner, bad); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("untrusted source: %v", err)
	}
	bad = makeRelease("1.2.0", 3)
	bad.Platform = idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS
	if _, err := publish(owner, bad); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("wrong target: %v", err)
	}
	if len(delivered) != 0 {
		t.Fatal("invalid releases must not notify")
	}

	valid := makeRelease("1.2.0", 3)
	created, err := publish(owner, valid)
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := publish(owner, valid)
	if err != nil || !proto.Equal(created, duplicate) {
		t.Fatalf("duplicate should return original metadata, err=%v", err)
	}
	if len(delivered) != 2 || delivered[0] != first || delivered[1] != second {
		t.Fatalf("incorrect notice recipients: %v", delivered)
	}
	changed := makeRelease("1.2.0", 3)
	changed.Changelog = "changed contents"
	if _, err := publish(owner, changed); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("different existing metadata: %v", err)
	}
	for _, candidate := range []*idv1.AppRelease{makeRelease("1.3.0", 2), makeRelease("1.1.0", 4)} {
		if _, err := publish(owner, candidate); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("downgrade: %v", err)
		}
	}
	store.releases[appID] = append(store.releases[appID], &ReleaseRecord{AppID: appID, Platform: platform, BuildNumber: 100, Version: "5.0.0"})
	for build, want := range map[int64]int{0: 1, 2: 1, 3: 0, 100: 0} {
		resp, err := svc.CheckUpdates(member, &idv1.CheckUpdatesRequest{Installed: []*idv1.InstalledAppVersion{{AppId: appID, Platform: platform, CurrentBuildNumber: build}}})
		if err != nil || len(resp.GetAvailableUpdates()) != want {
			t.Fatalf("CheckUpdates build=%d: %v %v", build, resp, err)
		}
		if want == 1 && resp.GetAvailableUpdates()[0].GetBuildNumber() != 3 {
			t.Fatal("served untrusted legacy update")
		}
	}
}
