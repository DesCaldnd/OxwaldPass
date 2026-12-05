package apps

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestFoodEd25519ManifestPublicationAndUpdateSelection(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey := base64.StdEncoding.EncodeToString(publicKey)
	trustJSON := fmt.Sprintf(`{"oxwald.food":{"ANDROID":{"ed25519_public_key":%q,"download_url":%q}}}`, encodedKey, foodReleaseURL)
	trust, err := ParseReleaseTrust(trustJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		fmt.Sprintf(`{"oxwald.food":{"ANDROID":{"ed25519_public_key":%q,"download_url":"https://github.com/DesCaldnd/OxwaldFood/releases/download/v{version}/other.apk"}}}`, encodedKey),
		fmt.Sprintf(`{"oxwald.food":{"WINDOWS":{"ed25519_public_key":%q,"download_url":%q}}}`, encodedKey, foodReleaseURL),
		fmt.Sprintf(`{"oxwald.food":{"ANDROID":{"rsa_public_key_der":"broken","download_url":%q}}}`, foodReleaseURL),
	} {
		if _, err := ParseReleaseTrust(invalid); err == nil {
			t.Fatal("accepted a non-canonical or non-Ed25519 Food release target")
		}
	}

	store := newMemAppsStore()
	svc := NewService(store, WithReleaseTrust(trust, func(context.Context) bool { return true }))
	manifest, err := svc.UpsertApp(context.Background(), AppRecord{
		AppID: foodReleaseAppID,
		Tier:  idv1.AppTier_APP_TIER_ECOSYSTEM,
		Manifest: &idv1.AppManifest{
			Name:           "OxwaldFood",
			AndroidPackage: "ru.oxwald.food",
			Platforms:      []idv1.DevicePlatform{idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if manifest.GetAppId() != foodReleaseAppID || manifest.GetAndroidPackage() != "ru.oxwald.food" ||
		!manifestSupportsPlatform(manifest, idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID) {
		t.Fatalf("unexpected Food manifest: %+v", manifest)
	}
	owner := auth.WithPrincipal(context.Background(), &auth.AuthPrincipal{
		UserID: "owner", AppID: foodReleaseAppID, AppTier: auth.TierEcosystem,
	})
	release := func(version string, build int64) *idv1.AppRelease {
		digest := sha256.Sum256([]byte("Food APK " + version))
		return &idv1.AppRelease{
			AppId: foodReleaseAppID, Platform: idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID,
			Version: version, BuildNumber: build,
			DownloadUrl: strings.ReplaceAll(foodReleaseURL, "{version}", version),
			Sha256:      hex.EncodeToString(digest[:]), SignatureEd25519: ed25519.Sign(privateKey, digest[:]),
		}
	}
	for _, candidate := range []*idv1.AppRelease{release("1.0.0", 10), release("1.1.0", 11)} {
		if _, err := svc.PublishRelease(owner, &idv1.PublishReleaseRequest{Release: candidate}); err != nil {
			t.Fatalf("publish Food %s: %v", candidate.Version, err)
		}
	}
	updates, err := svc.CheckUpdates(owner, &idv1.CheckUpdatesRequest{Installed: []*idv1.InstalledAppVersion{{
		AppId: foodReleaseAppID, Platform: idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID,
	}}})
	if err != nil || len(updates.GetAvailableUpdates()) != 1 || updates.GetAvailableUpdates()[0].GetVersion() != "1.1.0" ||
		len(updates.GetAvailableUpdates()[0].GetSignatureEd25519()) != ed25519.SignatureSize {
		t.Fatalf("unexpected Food update selection: %+v, %v", updates, err)
	}

	badURL := release("1.2.0", 12)
	badURL.DownloadUrl = strings.ReplaceAll(foodReleaseURL, "{version}", "1.2.0") + "?forged=1"
	if _, err := svc.PublishRelease(owner, &idv1.PublishReleaseRequest{Release: badURL}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("accepted non-canonical Food URL: %v", err)
	}
	badSignature := release("1.2.0", 12)
	badSignature.SignatureEd25519 = badSignature.SignatureEd25519[:63]
	if _, err := svc.PublishRelease(owner, &idv1.PublishReleaseRequest{Release: badSignature}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("accepted malformed Food signature: %v", err)
	}

	store.releases[foodReleaseAppID][1].SignatureEd25519[0] ^= 0xff
	updates, err = svc.CheckUpdates(owner, &idv1.CheckUpdatesRequest{Installed: []*idv1.InstalledAppVersion{{
		AppId: foodReleaseAppID, Platform: idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID, CurrentBuildNumber: 9,
	}}})
	if err != nil || len(updates.GetAvailableUpdates()) != 1 || updates.GetAvailableUpdates()[0].GetVersion() != "1.0.0" {
		t.Fatalf("corrupt Food signature was not excluded from selection: %+v, %v", updates, err)
	}
}
