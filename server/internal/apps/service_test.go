package apps

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type memAppsStore struct {
	mu       sync.RWMutex
	apps     map[string]*AppRecord
	releases map[string][]*ReleaseRecord // appID -> releases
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

func (m *memAppsStore) CreateRelease(_ context.Context, rel ReleaseRecord) (*ReleaseRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.releases[rel.AppID] {
		if existing.Platform == rel.Platform && existing.Version == rel.Version {
			return nil, ErrReleaseExists
		}
	}
	cp := cloneRelease(rel)
	m.releases[rel.AppID] = append(m.releases[rel.AppID], &cp)
	out := cloneRelease(cp)
	return &out, nil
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
	svc := NewService(store, WithBlobStore(blobs, "https://oxwald.ru/pass/files"))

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

	// 1. Publish v1.0.0 with direct external GitHub Releases URL.
	sha1 := strings.Repeat("1", 64)
	if _, err := svc.PublishRelease(ctxWithTier(auth.TierEcosystem), &idv1.PublishReleaseRequest{
		Release: &idv1.AppRelease{
			AppId:       "oxwald-hub",
			Platform:    idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
			Version:     "1.0.0",
			BuildNumber: 100,
			DownloadUrl: "https://github.com/DesCaldnd/OxwaldHub/releases/download/v1.0.0/setup.exe",
			Sha256:      sha1,
			Changelog:   "Initial release",
		},
	}); err != nil {
		t.Fatalf("PublishRelease v1.0.0 failed: %v", err)
	}

	// 2. Publish v1.1.0 with binary artifact stored in LocalHDDStore.
	payload := []byte("oxwald-hub-v1.1.0-binary-content")
	expectedSum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(expectedSum[:])

	rel2, err := svc.PublishReleaseWithArtifact(ctxWithTier(auth.TierEcosystem), &idv1.AppRelease{
		AppId:       "oxwald-hub",
		Platform:    idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
		Version:     "1.1.0",
		BuildNumber: 110,
		Changelog:   "Added RAID1 binary storage",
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

	// 4. CheckUpdateByVersion with same build_number but older SemVer returns update.
	verUpd, hasUpdate, err := svc.CheckUpdateByVersion(
		ctxWithTier(auth.TierEcosystem),
		"oxwald-hub",
		idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS,
		"1.1.0-beta.1",
		110,
	)
	if err != nil || !hasUpdate || verUpd.GetVersion() != "1.1.0" {
		t.Fatalf("expected SemVer upgrade from 1.1.0-beta.1 -> 1.1.0, got hasUpdate=%v rel=%+v err=%v", hasUpdate, verUpd, err)
	}

	// 5. ListReleases returns both releases.
	rels, err := svc.ListReleases(context.Background(), "oxwald-hub", idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS)
	if err != nil || len(rels) != 2 {
		t.Fatalf("expected 2 releases, got %d (err=%v)", len(rels), err)
	}
}
