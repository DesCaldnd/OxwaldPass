package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/apps"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	githubNumericID      = regexp.MustCompile("^[1-9][0-9]{0,20}$")
	githubRepositoryPart = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$")
	githubWorkflowPath   = regexp.MustCompile("^\\.github/workflows/[a-zA-Z0-9_-]+\\.ya?ml$")
)

const playerGitHubAppID = "oxwald.player"

var errPlayerAndroidCatalog = errors.New("OxwaldPlayer must be registered for Android in the ecosystem catalog")

// Check the catalog before Actions publishes an immutable GitHub release.
func checkPlayerAndroidCatalog(ctx context.Context, getApp func(context.Context, string) (*apps.AppRecord, error)) error {
	app, err := getApp(ctx, playerGitHubAppID)
	if errors.Is(err, apps.ErrNotFound) {
		return errPlayerAndroidCatalog
	}
	if err != nil {
		return err
	}
	if app.Tier != idv1.AppTier_APP_TIER_ECOSYSTEM ||
		!slices.Contains(app.Manifest.GetPlatforms(), idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID) {
		return errPlayerAndroidCatalog
	}
	return nil
}

type configuredGitHubPublisher struct {
	appID  string
	policy githubPublisherPolicy
	assets map[string]string
}

type githubPublisherConfig struct {
	Repository   string            `json:"repository"`
	RepositoryID string            `json:"repository_id"`
	OwnerID      string            `json:"owner_id"`
	Branch       string            `json:"branch"`
	Environment  string            `json:"environment"`
	Workflow     string            `json:"workflow"`
	Runner       string            `json:"runner"`
	Assets       map[string]string `json:"assets"`
}

func parseConfiguredGitHubPublishers(raw, issuer string) ([]configuredGitHubPublisher, error) {
	if raw == "" {
		return nil, nil
	}
	if !strings.HasPrefix(issuer, "https://") || !strings.HasSuffix(issuer, "/pass") {
		return nil, errors.New("GitHub release publishers require an https issuer under /pass")
	}
	var configs map[string]githubPublisherConfig
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if !decodeReleaseRequest(decoder, &configs) || configs == nil || len(configs) > 50 {
		return nil, errors.New("GITHUB_RELEASE_PUBLISHERS_JSON must be an object containing publisher policies")
	}
	publishers := make([]configuredGitHubPublisher, 0, len(configs))
	for appID, cfg := range configs {
		owner, repo, ok := strings.Cut(cfg.Repository, "/")
		if !nativeDeviceAppID.MatchString(appID) || len(appID) > 100 || appID == "oxwald.ibook" || appID == "oxwald.pass" ||
			!ok || !githubRepositoryPart.MatchString(owner) || !githubRepositoryPart.MatchString(repo) ||
			!githubNumericID.MatchString(cfg.RepositoryID) || !githubNumericID.MatchString(cfg.OwnerID) ||
			!githubRepositoryPart.MatchString(cfg.Branch) || !githubRepositoryPart.MatchString(cfg.Environment) ||
			!githubWorkflowPath.MatchString(cfg.Workflow) || (cfg.Runner != "self-hosted" && cfg.Runner != "github-hosted") ||
			len(cfg.Assets) == 0 {
			return nil, fmt.Errorf("invalid GitHub publisher policy for %s", appID)
		}
		// Migrate the original Buffer ConfigMap without changing publisher identity.
		if appID == "oxwald.buffer" && cfg.Repository == "DesCaldnd/OxwaldBuffer" && cfg.Assets["MACOS"] == "OxwaldBuffer-macos-arm64.zip" {
			cfg.Assets["MACOS"] = "OxwaldBuffer-macos-arm64.dmg"
		}
		for platform, asset := range cfg.Assets {
			if configuredGitHubPlatform(platform) == idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED || !githubRepositoryPart.MatchString(asset) {
				return nil, fmt.Errorf("invalid GitHub publisher asset for %s/%s", appID, platform)
			}
		}
		ref := "refs/heads/" + cfg.Branch
		policy := githubPublisherPolicy{
			audience:         issuer + "/releases/" + appID,
			subject:          "repo:" + cfg.Repository + ":environment:" + cfg.Environment,
			alternateSubject: "repo:" + owner + "@" + cfg.OwnerID + "/" + repo + "@" + cfg.RepositoryID + ":environment:" + cfg.Environment,
			repository:       cfg.Repository, repositoryID: cfg.RepositoryID, owner: owner, ownerID: cfg.OwnerID,
			ref: ref, environment: cfg.Environment, runner: cfg.Runner, workflow: cfg.Repository + "/" + cfg.Workflow + "@" + ref,
		}
		publishers = append(publishers, configuredGitHubPublisher{appID, policy, cfg.Assets})
	}
	return publishers, nil
}

func configuredGitHubPlatform(platform string) idv1.DevicePlatform {
	switch platform {
	case "ANDROID":
		return idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID
	case "LINUX":
		return idv1.DevicePlatform_DEVICE_PLATFORM_LINUX
	case "WINDOWS":
		return idv1.DevicePlatform_DEVICE_PLATFORM_WINDOWS
	case "MACOS":
		return idv1.DevicePlatform_DEVICE_PLATFORM_MACOS
	default:
		return idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED
	}
}

type configuredGitHubRelease struct {
	ibookGitHubRelease
	Platform         string `json:"platform"`
	SignatureEd25519 []byte `json:"signatureEd25519"`
}

func (p *ibookGitHubPublisher) serveConfigured(ctx context.Context, w http.ResponseWriter, body *json.Decoder, claims *githubReleaseClaims) {
	var release configuredGitHubRelease
	if !decodeReleaseRequest(body, &release) || !p.target.validRelease(release, claims.SHA) {
		http.Error(w, "invalid configured GitHub release metadata", http.StatusBadRequest)
		return
	}
	normalized, _ := json.Marshal(release)
	tokenDigest := sha256.Sum256([]byte(githubActionsIssuer + "\x00" + claims.ID + "\x00" + p.target.appID + "\x00" + release.Platform))
	allowed, err := p.claim(ctx, tokenDigest, sha256.Sum256(normalized), claims.ExpiresAt.Time)
	if err != nil {
		http.Error(w, "release assertion storage is temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	if !allowed {
		http.Error(w, "release assertion was already used for a different request", http.StatusConflict)
		return
	}
	if err := p.verifyPublishedAsset(ctx, release.ibookGitHubRelease, p.target.assets[release.Platform]); err != nil {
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
		AppId: p.target.appID, Platform: configuredGitHubPlatform(release.Platform),
		Version: release.Version, BuildNumber: release.BuildNumber, Sha256: release.SHA256,
		DownloadUrl: release.DownloadURL, SignatureEd25519: release.SignatureEd25519, Changelog: release.Changelog,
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
	_ = json.NewEncoder(w).Encode(configuredGitHubRelease{
		ibookGitHubRelease: ibookGitHubRelease{
			SourceSHA: release.SourceSHA, Version: record.GetVersion(), BuildNumber: record.GetBuildNumber(),
			SHA256: record.GetSha256(), DownloadURL: record.GetDownloadUrl(), Changelog: record.GetChangelog(),
		},
		Platform: release.Platform, SignatureEd25519: record.GetSignatureEd25519(),
	})
}

func (p configuredGitHubPublisher) validRelease(release configuredGitHubRelease, signedSHA string) bool {
	asset := p.assets[release.Platform]
	_, stable := stableVersion(release.Version)
	return asset != "" && stable && release.SourceSHA == signedSHA && release.BuildNumber > 0 &&
		digestPattern.MatchString("sha256:"+release.SHA256) && len(release.Changelog) <= 8192 &&
		len(release.SignatureEd25519) == ed25519.SignatureSize &&
		release.DownloadURL == "https://github.com/"+p.policy.repository+"/releases/download/v"+release.Version+"/"+asset
}
