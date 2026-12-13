package apps

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	ibookReleaseAppID       = "oxwald.ibook"
	ibookReleaseURL         = "https://github.com/DesCaldnd/OxwaldIBook/releases/download/v{version}/OxwaldIBook-android.apk"
	foodReleaseAppID        = "oxwald.food"
	foodReleaseURL          = "https://github.com/DesCaldnd/OxwaldFood/releases/download/v{version}/OxwaldFood-android.apk"
	rsaReleaseSignatureSize = 512
)

type releaseTarget struct {
	appID    string
	platform idv1.DevicePlatform
}

type trustedReleaseSource struct {
	ed25519Key  ed25519.PublicKey
	rsaKey      *rsa.PublicKey
	downloadURL string
}

// ReleaseTrust contains operator-configured artifact verification for each target.
type ReleaseTrust map[releaseTarget]trustedReleaseSource

// ParseReleaseTrust parses the optional APP_RELEASE_TRUST_JSON object keyed by
// app ID and platform. Unconfigured targets cannot publish or offer updates.
func ParseReleaseTrust(raw string) (ReleaseTrust, error) {
	trust := make(ReleaseTrust)
	if strings.TrimSpace(raw) == "" {
		return trust, nil
	}
	var sources map[string]map[string]struct {
		Ed25519Key  string `json:"ed25519_public_key"`
		RSAKey      string `json:"rsa_public_key_der"`
		DownloadURL string `json:"download_url"`
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if !json.Valid([]byte(raw)) || decoder.Decode(&sources) != nil || sources == nil {
		return nil, fmt.Errorf("APP_RELEASE_TRUST_JSON must contain trusted release sources")
	}
	for appID, platforms := range sources {
		if !appIDRegexp.MatchString(appID) || len(platforms) == 0 {
			return nil, fmt.Errorf("APP_RELEASE_TRUST_JSON contains an invalid app or empty platform map")
		}
		for platform, source := range platforms {
			target := releaseTarget{appID, dbToPlatform(platform)}
			if !knownReleasePlatform(target.platform) ||
				platformToDB(target.platform) != platform || strings.Count(source.DownloadURL, "{version}") != 1 ||
				!validReleaseTemplate(source.DownloadURL) {
				return nil, fmt.Errorf("APP_RELEASE_TRUST_JSON contains an invalid release source for %s/%s", appID, platform)
			}
			// Keep the pinned key and repository when upgrading existing installations.
			const bufferBase = "https://github.com/DesCaldnd/OxwaldBuffer/releases/download/v{version}/OxwaldBuffer-macos-arm64."
			if appID == "oxwald.buffer" && platform == "MACOS" && source.DownloadURL == bufferBase+"zip" {
				source.DownloadURL = bufferBase + "dmg"
			}
			entry := trustedReleaseSource{downloadURL: source.DownloadURL}
			if appID == ibookReleaseAppID {
				key := parseReleaseRSAKey(source.RSAKey)
				if platform != "ANDROID" || source.DownloadURL != ibookReleaseURL || source.Ed25519Key != "" || key == nil {
					return nil, fmt.Errorf("APP_RELEASE_TRUST_JSON requires the existing OxwaldIBook RSA-4096 key and canonical Android asset URL")
				}
				entry.rsaKey = key
			} else {
				if appID == foodReleaseAppID && (platform != "ANDROID" || source.DownloadURL != foodReleaseURL) {
					return nil, fmt.Errorf("APP_RELEASE_TRUST_JSON requires the canonical OxwaldFood Android asset URL")
				}
				key, err := base64.StdEncoding.Strict().DecodeString(source.Ed25519Key)
				if err != nil || len(key) != ed25519.PublicKeySize || source.RSAKey != "" {
					return nil, fmt.Errorf("APP_RELEASE_TRUST_JSON contains an invalid Ed25519 public key for %s/%s", appID, platform)
				}
				entry.ed25519Key = key
			}
			trust[target] = entry
		}
	}
	return trust, nil
}

func parseReleaseRSAKey(raw string) *rsa.PublicKey {
	der, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok || key.N.BitLen() != rsaReleaseSignatureSize*8 || key.E < 3 || key.E%2 == 0 {
		return nil
	}
	return key
}

func validReleaseTemplate(raw string) bool {
	const marker = "oxwald-version-marker"
	if strings.Contains(raw, marker) || strings.ContainsAny(strings.ReplaceAll(raw, "{version}", ""), "{}") {
		return false
	}
	parsed, err := url.Parse(strings.ReplaceAll(raw, "{version}", marker))
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil &&
		!parsed.ForceQuery && parsed.RawQuery == "" && parsed.Fragment == "" && strings.Contains(parsed.Path, marker)
}

func knownReleasePlatform(platform idv1.DevicePlatform) bool {
	return platformToDB(platform) != "UNSPECIFIED"
}

func (t ReleaseTrust) sourceFor(rel ReleaseRecord) (trustedReleaseSource, []byte, error) {
	source, ok := t[releaseTarget{rel.AppID, rel.Platform}]
	if !ok {
		return source, nil, status.Error(codes.FailedPrecondition, "release source is not configured for this app and platform")
	}
	version := strings.TrimPrefix(rel.Version, "v")
	if rel.DownloadURL != strings.ReplaceAll(source.downloadURL, "{version}", version) {
		return source, nil, status.Error(codes.InvalidArgument, "download_url does not match the trusted release source")
	}
	digest, err := hex.DecodeString(rel.SHA256)
	if err != nil || len(digest) != sha256.Size {
		return source, nil, status.Error(codes.InvalidArgument, "release must contain a SHA-256 digest")
	}
	return source, digest, nil
}

func (t ReleaseTrust) verify(rel ReleaseRecord) error {
	source, digest, err := t.sourceFor(rel)
	if err != nil {
		return err
	}
	return source.verifySignature(rel, digest)
}

func (source trustedReleaseSource) verifySignature(rel ReleaseRecord, digest []byte) error {
	if source.rsaKey != nil {
		// SHA256withRSA signs its SHA-256 of the 32 raw APK-digest bytes.
		signed := sha256.Sum256(digest)
		if len(rel.SignatureEd25519) != 0 || len(rel.RSASignature) != rsaReleaseSignatureSize ||
			rsa.VerifyPKCS1v15(source.rsaKey, crypto.SHA256, signed[:], rel.RSASignature) != nil {
			return status.Error(codes.InvalidArgument, "release must contain a valid RSA signature of the SHA-256 digest")
		}
		return nil
	}
	if len(rel.RSASignature) != 0 || !ed25519.Verify(source.ed25519Key, digest, rel.SignatureEd25519) {
		return status.Error(codes.InvalidArgument, "release must contain a valid Ed25519 signature of the SHA-256 digest")
	}
	return nil
}

func newReleaseSignatureClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: transport,
		Timeout:   8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 1 && via[0].URL.Host == "github.com" && req.URL.Scheme == "https" && req.URL.User == nil &&
				req.URL.Fragment == "" && (req.URL.Host == "release-assets.githubusercontent.com" || req.URL.Host == "objects.githubusercontent.com") {
				return nil
			}
			return http.ErrUseLastResponse
		},
	}
}

func (s *Service) fetchReleaseRSASignature(ctx context.Context, apkURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apkURL+".sig", nil)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid release signature URL")
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := s.releaseSignatureClient.Do(req)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "release signature download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, status.Error(codes.FailedPrecondition, "release signature asset does not exist")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, status.Error(codes.Unavailable, "release signature download was not accepted")
	}
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		return nil, status.Error(codes.InvalidArgument, "unexpected encoding for release signature")
	}
	if resp.ContentLength >= 0 && resp.ContentLength != rsaReleaseSignatureSize {
		return nil, status.Error(codes.InvalidArgument, "release signature asset must be 512 bytes")
	}
	signature, err := io.ReadAll(io.LimitReader(resp.Body, rsaReleaseSignatureSize+1))
	if err != nil {
		return nil, status.Error(codes.Unavailable, "could not read release signature asset")
	}
	if len(signature) != rsaReleaseSignatureSize {
		return nil, status.Error(codes.InvalidArgument, "release signature asset must be 512 bytes")
	}
	return signature, nil
}

// WithReleaseSignatureTransport provides a transport for detached signature fetching.
// The service still applies the HTTPS redirect, timeout, and response size policy.
func WithReleaseSignatureTransport(transport http.RoundTripper) Option {
	return func(s *Service) { s.releaseSignatureClient = newReleaseSignatureClient(transport) }
}

// WithReleaseTrust enables owner-only releases for configured app targets.
// owner must check the current OxwaldPass owner status established by middleware.
func WithReleaseTrust(trust ReleaseTrust, owner func(context.Context) bool) Option {
	return func(s *Service) {
		s.releaseTrust = trust
		s.releaseOwner = owner
	}
}

// WithReleaseNoticeDelivery delivers a newly committed feed notice to active clients.
func WithReleaseNoticeDelivery(deliver func(context.Context, ReleaseNotice)) Option {
	return func(s *Service) { s.deliverReleaseNotice = deliver }
}
