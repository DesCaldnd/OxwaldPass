package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	ibookPublisherVerifyPath = ibookPublisherPath + "/verify"
	ibookGitHubAPI           = "https://api.github.com/repos/" + ibookPublisherRepo
	ibookReleaseAssetName    = "OxwaldIBook-android.apk"
	ibookReleaseDownloads    = "https://github.com/" + ibookPublisherRepo + "/releases/download/"
)

var errGitHubReleaseConflict = errors.New("published GitHub metadata does not match the release")

type ibookGitHubRelease struct {
	SourceSHA   string `json:"sourceSha"`
	Version     string `json:"version"`
	BuildNumber int64  `json:"buildNumber"`
	SHA256      string `json:"sha256"`
	DownloadURL string `json:"downloadUrl"`
	Changelog   string `json:"changelog"`
}

type ibookGitHubPublisher struct {
	target       *configuredGitHubPublisher
	keys         *githubActionsKeys
	client       *http.Client
	claim        func(context.Context, [32]byte, [32]byte, time.Time) (bool, error)
	publish      func(context.Context, *idv1.AppRelease) (*idv1.AppRelease, error)
	checkCatalog func(context.Context) error
}

func newIBookGitHubPublisher(pool *pgxpool.Pool, publish func(context.Context, *idv1.AppRelease) (*idv1.AppRelease, error)) *ibookGitHubPublisher {
	client := &http.Client{
		Timeout:       6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &ibookGitHubPublisher{
		keys: &githubActionsKeys{client: client, now: time.Now}, client: client, publish: publish,
		claim: func(ctx context.Context, token, body [32]byte, expiry time.Time) (bool, error) {
			// Bind an assertion durably before any publish attempt, while allowing
			// the same normalized request to retry after an upstream failure.
			const query = `
WITH expired AS (DELETE FROM github_release_assertions WHERE expires_at <= now())
INSERT INTO github_release_assertions (token_digest, request_digest, expires_at)
VALUES ($1, $2, $3)
ON CONFLICT (token_digest) DO UPDATE SET request_digest = github_release_assertions.request_digest
WHERE github_release_assertions.request_digest = EXCLUDED.request_digest
RETURNING true`
			var allowed bool
			err := pool.QueryRow(ctx, query, token[:], body[:], expiry).Scan(&allowed)
			if errors.Is(err, pgx.ErrNoRows) {
				return false, nil
			}
			return allowed, err
		},
	}
}

func (p *ibookGitHubPublisher) register(mux *http.ServeMux) {
	path := p.path()
	mux.HandleFunc("POST "+path, p.serve)
	mux.HandleFunc("POST "+path+"/verify", p.serve)
}

func (p *ibookGitHubPublisher) path() string {
	if p.target != nil {
		return "/pass/releases/" + p.target.appID
	}
	return ibookPublisherPath
}

func (p *ibookGitHubPublisher) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || len(auth[0]) > 16<<10 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "GitHub Actions identity is required", http.StatusUnauthorized)
		return
	}
	scheme, raw, found := strings.Cut(auth[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "GitHub Actions identity is required", http.StatusUnauthorized)
		return
	}
	policy := legacyIBookPublisherPolicy
	if p.target != nil {
		policy = p.target.policy
	}
	claims, err := verifyGitHubPublisher(ctx, p.keys, raw, policy)
	if err != nil {
		switch {
		case errors.Is(err, errGitHubUnavailable):
			http.Error(w, errGitHubUnavailable.Error(), http.StatusServiceUnavailable)
		case errors.Is(err, errGitHubReleaseScope):
			http.Error(w, errGitHubReleaseScope.Error(), http.StatusForbidden)
		default:
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, errGitHubReleaseAuth.Error(), http.StatusUnauthorized)
		}
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		http.Error(w, "application/json is required", http.StatusUnsupportedMediaType)
		return
	}
	body := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	body.DisallowUnknownFields()
	if r.URL.Path == p.path()+"/verify" {
		var proof struct {
			SourceSHA string `json:"sourceSha"`
		}
		if !decodeReleaseRequest(body, &proof) || proof.SourceSHA != claims.SHA {
			http.Error(w, "sourceSha must match the GitHub Actions identity", http.StatusBadRequest)
			return
		}
		if p.checkCatalog != nil {
			if err := p.checkCatalog(ctx); err != nil {
				if errors.Is(err, errPlayerAndroidCatalog) {
					http.Error(w, errPlayerAndroidCatalog.Error(), http.StatusConflict)
				} else {
					http.Error(w, "release registry is temporarily unavailable", http.StatusServiceUnavailable)
				}
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if p.target != nil {
		p.serveConfigured(ctx, w, body, claims)
		return
	}
	var release ibookGitHubRelease
	if !decodeReleaseRequest(body, &release) || !release.valid(claims.SHA) {
		http.Error(w, "invalid OxwaldIBook Android release metadata", http.StatusBadRequest)
		return
	}
	normalized, _ := json.Marshal(release)
	tokenDigest := sha256.Sum256([]byte(githubActionsIssuer + "\x00" + claims.ID))
	allowed, err := p.claim(ctx, tokenDigest, sha256.Sum256(normalized), claims.ExpiresAt.Time)
	if err != nil {
		http.Error(w, "release assertion storage is temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	if !allowed {
		http.Error(w, "release assertion was already used for a different request", http.StatusConflict)
		return
	}
	if err := p.verifyRelease(ctx, release); err != nil {
		if errors.Is(err, errGitHubReleaseConflict) {
			http.Error(w, errGitHubReleaseConflict.Error(), http.StatusConflict)
		} else {
			http.Error(w, errGitHubUnavailable.Error(), http.StatusServiceUnavailable)
		}
		return
	}
	if !p.keys.now().Before(claims.ExpiresAt.Time) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, errGitHubReleaseAuth.Error(), http.StatusUnauthorized)
		return
	}
	record, err := p.publish(ctx, &idv1.AppRelease{
		AppId: "oxwald.ibook", Platform: idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID,
		Version: release.Version, BuildNumber: release.BuildNumber, Sha256: release.SHA256,
		DownloadUrl: release.DownloadURL, Changelog: release.Changelog,
	})
	if err != nil {
		switch status.Code(err) {
		case codes.InvalidArgument:
			http.Error(w, "release metadata or signature is invalid", http.StatusBadRequest)
		case codes.AlreadyExists, codes.FailedPrecondition:
			http.Error(w, "release conflicts with the trusted registry", http.StatusConflict)
		default:
			http.Error(w, "release registry is temporarily unavailable", http.StatusServiceUnavailable)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ibookGitHubRelease{
		SourceSHA: release.SourceSHA, Version: record.GetVersion(), BuildNumber: record.GetBuildNumber(),
		SHA256: record.GetSha256(), DownloadURL: record.GetDownloadUrl(), Changelog: record.GetChangelog(),
	})
}

func decodeReleaseRequest(decoder *json.Decoder, target any) bool {
	if decoder.Decode(target) != nil {
		return false
	}
	return decoder.Decode(new(any)) == io.EOF
}

func (release ibookGitHubRelease) valid(signedSHA string) bool {
	_, stable := stableVersion(release.Version)
	return stable && release.SourceSHA == signedSHA && release.BuildNumber > 0 &&
		digestPattern.MatchString("sha256:"+release.SHA256) && len(release.Changelog) <= 8192 &&
		release.DownloadURL == ibookReleaseDownloads+"v"+release.Version+"/"+ibookReleaseAssetName
}

func (p *ibookGitHubPublisher) verifyRelease(ctx context.Context, release ibookGitHubRelease) error {
	return p.verifyPublishedAsset(ctx, release, ibookReleaseAssetName)
}

func (p *ibookGitHubPublisher) verifyPublishedAsset(ctx context.Context, release ibookGitHubRelease, assetName string) error {
	tag := "v" + release.Version
	payload, err := p.readGitHub(ctx, "/releases/tags/"+tag, "application/vnd.github+json", 1<<20)
	if err != nil {
		return err
	}
	var published struct {
		Tag         string    `json:"tag_name"`
		Draft       bool      `json:"draft"`
		Prerelease  bool      `json:"prerelease"`
		PublishedAt time.Time `json:"published_at"`
		Assets      []struct {
			Name   string `json:"name"`
			State  string `json:"state"`
			URL    string `json:"browser_download_url"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(payload, &published); err != nil {
		return errGitHubUnavailable
	}
	if published.Tag != tag || published.Draft || published.Prerelease || published.PublishedAt.IsZero() {
		return errGitHubReleaseConflict
	}
	var found bool
	for _, asset := range published.Assets {
		if asset.Name != assetName {
			continue
		}
		if found || asset.URL != release.DownloadURL {
			return errGitHubReleaseConflict
		}
		if asset.State != "uploaded" || asset.Digest == "" {
			return errGitHubUnavailable
		}
		if asset.Digest != "sha256:"+release.SHA256 {
			return errGitHubReleaseConflict
		}
		found = true
	}
	if !found {
		return errGitHubUnavailable
	}
	commit, err := p.readGitHub(ctx, "/commits/tags/"+tag, "application/vnd.github.sha", 128)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(commit)) != release.SourceSHA {
		return errGitHubReleaseConflict
	}
	return nil
}

func (p *ibookGitHubPublisher) readGitHub(ctx context.Context, path, accept string, bound int64) ([]byte, error) {
	api := ibookGitHubAPI
	if p.target != nil {
		api = "https://api.github.com/repos/" + p.target.policy.repository
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api+path, nil)
	if err != nil {
		return nil, errGitHubUnavailable
	}
	req.Header.Set("Accept", accept)
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, errGitHubUnavailable
	}
	data, err := readReleaseResponse(resp, bound)
	if err != nil {
		return nil, errGitHubUnavailable
	}
	return data, nil
}
