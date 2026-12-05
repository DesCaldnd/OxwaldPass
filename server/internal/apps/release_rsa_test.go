package apps

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/DesCaldnd/OxwaldApi/go/auth"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type releaseRoundTrip func(*http.Request) (*http.Response, error)

func (fn releaseRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestIBookRSAReleaseVerification(t *testing.T) {
	key, err := rsa.GenerateKey(nil, 4096)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	base64DER := base64.StdEncoding.EncodeToString(der)
	config := func(app, rsaKey, edKey, source string) string {
		raw, err := json.Marshal(map[string]any{app: map[string]any{"ANDROID": map[string]string{
			"rsa_public_key_der": rsaKey, "ed25519_public_key": edKey, "download_url": source,
		}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	trust, err := ParseReleaseTrust(config(ibookReleaseAppID, base64DER, "", ibookReleaseURL))
	if err != nil {
		t.Fatal(err)
	}
	edKey := base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	for _, invalid := range []string{
		config(ibookReleaseAppID, "", edKey, ibookReleaseURL),
		config(ibookReleaseAppID, base64DER, edKey, ibookReleaseURL),
		config(ibookReleaseAppID, base64DER, "", "https://github.com/New/Owner/{version}/other.apk"),
		config(ibookReleaseAppID, "broken-key", "", ibookReleaseURL),
		config("another.app", base64DER, "", ibookReleaseURL),
	} {
		if _, err := ParseReleaseTrust(invalid); err == nil {
			t.Fatal("accepted an invalid RSA release target or key")
		}
	}

	digest := sha256.Sum256([]byte("fixture APK bytes"))
	signedDigest := sha256.Sum256(digest[:])
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, signedDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	badInputSignature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	const platform = idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID
	const version = "1.2.3"
	apkURL := strings.ReplaceAll(ibookReleaseURL, "{version}", version)
	owner := auth.WithPrincipal(context.Background(), &auth.AuthPrincipal{UserID: "owner", AppID: ibookReleaseAppID, AppTier: auth.TierEcosystem})
	otherApp := auth.WithPrincipal(context.Background(), &auth.AuthPrincipal{UserID: "owner", AppID: "another.app", AppTier: auth.TierEcosystem})
	req := &idv1.PublishReleaseRequest{Release: &idv1.AppRelease{
		AppId: ibookReleaseAppID, Platform: platform, Version: version, BuildNumber: 23,
		DownloadUrl: apkURL, Sha256: hex.EncodeToString(digest[:]),
	}}
	fixtureService := func(t *testing.T, transport releaseRoundTrip) (*Service, *memAppsStore, *int) {
		t.Helper()
		store := newMemAppsStore()
		store.users = map[releaseTarget][]uuid.UUID{{ibookReleaseAppID, platform}: {uuid.New()}}
		delivered := 0
		svc := NewService(store, WithReleaseTrust(trust, func(context.Context) bool { return true }),
			WithReleaseSignatureTransport(transport),
			WithReleaseNoticeDelivery(func(context.Context, ReleaseNotice) { delivered++ }))
		if _, err := svc.UpsertApp(context.Background(), AppRecord{
			AppID: ibookReleaseAppID, Tier: idv1.AppTier_APP_TIER_ECOSYSTEM,
			Manifest: &idv1.AppManifest{Platforms: []idv1.DevicePlatform{platform}},
		}); err != nil {
			t.Fatal(err)
		}
		return svc, store, &delivered
	}
	response := func(status int, content []byte, headers http.Header) *http.Response {
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(content)), Header: headers, ContentLength: -1}
	}

	t.Run("canonical HTTPS redirect, once-only delivery and no query network calls", func(t *testing.T) {
		var calls []string
		svc, store, delivered := fixtureService(t, func(request *http.Request) (*http.Response, error) {
			calls = append(calls, request.URL.String())
			if request.Method != http.MethodGet || request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" {
				t.Fatal("detached signature request sent unexpected method or credentials")
			}
			if request.URL.Host == "github.com" {
				return response(http.StatusFound, nil, http.Header{"Location": {"https://release-assets.githubusercontent.com/fixture?validation=example"}}), nil
			}
			return response(http.StatusOK, signature, nil), nil
		})
		if _, err := svc.PublishRelease(otherApp, req); status.Code(err) != codes.PermissionDenied || len(calls) != 0 {
			t.Fatalf("another app should not trigger signature fetching: %v", err)
		}
		withEd := proto.Clone(req).(*idv1.PublishReleaseRequest)
		withEd.Release.SignatureEd25519 = bytes.Repeat([]byte{1}, ed25519.SignatureSize)
		if _, err := svc.PublishRelease(owner, withEd); status.Code(err) != codes.InvalidArgument || len(calls) != 0 {
			t.Fatalf("RSA must not accept a populated Ed25519 field: %v", err)
		}
		withWrongURL := proto.Clone(req).(*idv1.PublishReleaseRequest)
		withWrongURL.Release.DownloadUrl = apkURL + "?untrusted=1"
		if _, err := svc.PublishRelease(owner, withWrongURL); status.Code(err) != codes.InvalidArgument || len(calls) != 0 {
			t.Fatalf("RSA must not fetch a caller-controlled URL: %v", err)
		}
		created, err := svc.PublishRelease(owner, req)
		if err != nil {
			t.Fatal(err)
		}
		retry, err := svc.PublishRelease(owner, req)
		if err != nil || !proto.Equal(retry, created) || len(created.GetRelease().GetSignatureEd25519()) != 0 || *delivered != 1 {
			t.Fatalf("unexpected release retry: %v", err)
		}
		updates := &idv1.CheckUpdatesRequest{Installed: []*idv1.InstalledAppVersion{{AppId: ibookReleaseAppID, Platform: platform}}}
		available, err := svc.CheckUpdates(owner, updates)
		if err != nil || len(available.GetAvailableUpdates()) != 1 || len(calls) != 2 || calls[0] != apkURL+".sig" {
			t.Fatalf("expected one signed update and only original download: calls=%v err=%v", calls, err)
		}
		store.releases[ibookReleaseAppID][0].RSASignature[0] ^= 0xff
		available, err = svc.CheckUpdates(owner, updates)
		if err != nil || len(available.GetAvailableUpdates()) != 0 || len(calls) != 2 {
			t.Fatalf("corrupt stored signature reached CheckUpdates: %v", err)
		}
	})

	for _, redirect := range []string{
		"http://release-assets.githubusercontent.com/fixture",
		"https://release-assets.githubusercontent.com.invalid/fixture",
		"https://release-assets.githubusercontent.com:443/fixture",
		"https://user@release-assets.githubusercontent.com/fixture",
		"https://github.com/DoNotFollow/other",
	} {
		t.Run("reject redirect "+redirect, func(t *testing.T) {
			calls := 0
			svc, _, delivered := fixtureService(t, func(request *http.Request) (*http.Response, error) {
				calls++
				return response(http.StatusFound, nil, http.Header{"Location": {redirect}}), nil
			})
			if _, err := svc.PublishRelease(owner, req); status.Code(err) != codes.Unavailable || calls != 1 || *delivered != 0 {
				t.Fatalf("untrusted redirect was followed or published: requests=%d error=%v", calls, err)
			}
		})
	}

	for _, asset := range []struct {
		name     string
		contents []byte
	}{
		{"short signature", signature[:511]},
		{"oversized streamed asset", append(bytes.Clone(signature), 0)},
		{"signature over the wrong hash layer", badInputSignature},
	} {
		t.Run(asset.name, func(t *testing.T) {
			svc, _, delivered := fixtureService(t, func(request *http.Request) (*http.Response, error) {
				return response(http.StatusOK, asset.contents, nil), nil
			})
			if _, err := svc.PublishRelease(owner, req); status.Code(err) != codes.InvalidArgument || *delivered != 0 {
				t.Fatalf("invalid asset accepted: %v", err)
			}
		})
	}
}
