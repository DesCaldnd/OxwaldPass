package apps

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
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

var (
	sha256HexRegexp = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	appIDRegexp     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// Option configures an Apps Service.
type Option func(*Service)

// WithBlobStore configures optional RAID1 HDD blob storage for self-hosted release artifacts.
func WithBlobStore(blobs storage.BlobStore, baseDownloadURL string) Option {
	return func(s *Service) {
		s.blobs = blobs
		s.baseDownloadURL = strings.TrimRight(strings.TrimSpace(baseDownloadURL), "/")
	}
}

// WithClock overrides the clock used by Service (primarily for testing).
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// Service implements idv1.AppsServiceServer plus Admin CRUD helpers.
type Service struct {
	idv1.UnimplementedAppsServiceServer
	store                  Store
	blobs                  storage.BlobStore
	baseDownloadURL        string
	now                    func() time.Time
	releaseTrust           ReleaseTrust
	releaseOwner           func(context.Context) bool
	releaseSignatureClient *http.Client
	deliverReleaseNotice   func(context.Context, ReleaseNotice)
}

// NewService constructs an AppsService backed by store.
func NewService(store Store, opts ...Option) *Service {
	s := &Service{
		store:                  store,
		baseDownloadURL:        "https://oxwald.ru/pass/releases",
		now:                    func() time.Time { return time.Now().UTC() },
		releaseSignatureClient: newReleaseSignatureClient(nil),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func requirePrincipal(ctx context.Context) (*auth.AuthPrincipal, error) {
	p, ok := auth.FromContext(ctx)
	if !ok || strings.TrimSpace(p.UserID) == "" {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	return p, nil
}

func requireEcosystem(ctx context.Context) (*auth.AuthPrincipal, error) {
	p, err := requirePrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if !p.IsEcosystem() {
		return nil, status.Error(codes.PermissionDenied, "ECOSYSTEM app tier required")
	}
	return p, nil
}

// ListApps returns application manifests filtered by optional tier and platform.
func (s *Service) ListApps(ctx context.Context, req *idv1.ListAppsRequest) (*idv1.ListAppsResponse, error) {
	if _, err := requirePrincipal(ctx); err != nil {
		return nil, err
	}

	var tierFilter idv1.AppTier
	var platformFilter idv1.DevicePlatform
	if req != nil {
		tierFilter = req.GetTierFilter()
		platformFilter = req.GetPlatformFilter()
	}

	recs, err := s.store.ListApps(ctx, tierFilter, platformFilter)
	if err != nil {
		return nil, mapStoreErr(err)
	}

	manifests := make([]*idv1.AppManifest, 0, len(recs))
	for _, r := range recs {
		if r.Manifest != nil {
			manifests = append(manifests, proto.Clone(r.Manifest).(*idv1.AppManifest))
		}
	}

	return &idv1.ListAppsResponse{Apps: manifests}, nil
}

// GetAppManifest returns the manifest for a single application by app_id.
func (s *Service) GetAppManifest(ctx context.Context, req *idv1.GetAppManifestRequest) (*idv1.GetAppManifestResponse, error) {
	if _, err := requirePrincipal(ctx); err != nil {
		return nil, err
	}
	if req == nil || strings.TrimSpace(req.GetAppId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "app_id is required")
	}

	rec, err := s.store.GetApp(ctx, strings.TrimSpace(req.GetAppId()))
	if err != nil {
		return nil, mapStoreErr(err)
	}

	return &idv1.GetAppManifestResponse{
		Manifest: proto.Clone(rec.Manifest).(*idv1.AppManifest),
	}, nil
}

// CheckUpdates compares installed app versions against published releases using build_number and SemVer.
// Restricted to ECOSYSTEM tier applications.
func (s *Service) CheckUpdates(ctx context.Context, req *idv1.CheckUpdatesRequest) (*idv1.CheckUpdatesResponse, error) {
	if _, err := requireEcosystem(ctx); err != nil {
		return nil, err
	}
	if req == nil {
		return &idv1.CheckUpdatesResponse{}, nil
	}

	var updates []*idv1.AppRelease
	seen := make(map[releaseTarget]bool)
	for _, inst := range req.GetInstalled() {
		appID := strings.TrimSpace(inst.GetAppId())
		plat := inst.GetPlatform()
		target := releaseTarget{appID, plat}
		if !appIDRegexp.MatchString(appID) || !knownReleasePlatform(plat) || inst.GetCurrentBuildNumber() < 0 || seen[target] {
			continue
		}
		seen[target] = true
		latest, err := s.latestTrustedRelease(ctx, target)
		if err != nil {
			return nil, err
		}
		if latest == nil {
			continue
		}
		if latest.BuildNumber > inst.GetCurrentBuildNumber() {
			updates = append(updates, releaseToProto(latest))
		}
	}

	return &idv1.CheckUpdatesResponse{
		AvailableUpdates: updates,
	}, nil
}

// CheckUpdateByVersion checks whether a newer release exists compared to both currentVersion (SemVer)
// and currentBuildNumber.
func (s *Service) CheckUpdateByVersion(ctx context.Context, appID string, platform idv1.DevicePlatform, currentVersion string, currentBuildNumber int64) (*idv1.AppRelease, bool, error) {
	if _, err := requireEcosystem(ctx); err != nil {
		return nil, false, err
	}

	latest, err := s.latestTrustedRelease(ctx, releaseTarget{strings.TrimSpace(appID), platform})
	if err != nil {
		return nil, false, err
	}
	if latest == nil {
		return nil, false, nil
	}

	if latest.BuildNumber > currentBuildNumber && (currentVersion == "" || CompareSemVer(latest.Version, currentVersion) >= 0) {
		return releaseToProto(latest), true, nil
	}
	return nil, false, nil
}

func (s *Service) latestTrustedRelease(ctx context.Context, target releaseTarget) (*ReleaseRecord, error) {
	if _, ok := s.releaseTrust[target]; !ok {
		return nil, nil
	}
	app, err := s.store.GetApp(ctx, target.appID)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if app.Tier != idv1.AppTier_APP_TIER_ECOSYSTEM || !manifestSupportsPlatform(app.Manifest, target.platform) {
		return nil, nil
	}
	releases, err := s.store.ListReleases(ctx, target.appID, target.platform)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	var latest *ReleaseRecord
	for _, release := range releases {
		if release.BuildNumber > 0 && s.releaseTrust.verify(*release) == nil && IsNewerRelease(release, latest) {
			if _, err := ParseSemVer(release.Version); err == nil {
				latest = release
			}
		}
	}
	return latest, nil
}

// PublishRelease publishes a new release metadata record (supporting external download URLs such as GitHub Releases).
// Requires a live cluster owner token issued for the target application.
func (s *Service) PublishRelease(ctx context.Context, req *idv1.PublishReleaseRequest) (*idv1.PublishReleaseResponse, error) {
	if req == nil || req.GetRelease() == nil {
		return nil, status.Error(codes.InvalidArgument, "release is required")
	}

	created, err := s.publishReleaseInternal(ctx, req.GetRelease(), "")
	if err != nil {
		return nil, err
	}
	return &idv1.PublishReleaseResponse{
		Release: releaseToProto(created),
	}, nil
}

// PublishReleaseWithArtifact stores a binary artifact in BlobStore (if configured) and publishes the release.
// If artifact is nil, it falls back to direct external download_url metadata.
func (s *Service) PublishReleaseWithArtifact(ctx context.Context, rel *idv1.AppRelease, artifact io.Reader, filename string) (*idv1.AppRelease, error) {
	if rel == nil {
		return nil, status.Error(codes.InvalidArgument, "release is required")
	}

	cloned := proto.Clone(rel).(*idv1.AppRelease)
	var filePath string
	var putArtifact func() error

	if artifact != nil {
		if s.blobs == nil {
			return nil, status.Error(codes.FailedPrecondition, "blob storage is not configured")
		}
		appID := strings.TrimSpace(cloned.GetAppId())
		version := strings.TrimPrefix(strings.TrimSpace(cloned.GetVersion()), "v")
		if !appIDRegexp.MatchString(appID) {
			return nil, status.Error(codes.InvalidArgument, "invalid app_id")
		}
		if _, err := ParseSemVer(version); err != nil {
			return nil, status.Error(codes.InvalidArgument, "version must be valid SemVer")
		}
		if !knownReleasePlatform(cloned.GetPlatform()) {
			return nil, status.Error(codes.InvalidArgument, "platform is required")
		}
		filePath = fmt.Sprintf("releases/%s/%s/%s/%s", appID, strings.ToLower(platformToDB(cloned.GetPlatform())), version, sanitizeFilename(filename))
		if strings.TrimSpace(cloned.GetDownloadUrl()) == "" && s.baseDownloadURL != "" {
			cloned.DownloadUrl = s.baseDownloadURL + "/" + filePath
		}
		if _, _, err := s.prepareRelease(ctx, cloned, filePath); err != nil {
			return nil, err
		}
		staged, err := os.CreateTemp("", "oxwaldpass-release-*")
		if err != nil {
			return nil, status.Error(codes.Internal, "failed to stage release artifact")
		}
		defer os.Remove(staged.Name())
		defer staged.Close()
		hasher := sha256.New()
		if _, err := io.Copy(io.MultiWriter(staged, hasher), artifact); err != nil {
			return nil, status.Error(codes.Internal, "failed to stage release artifact")
		}
		if !strings.EqualFold(cloned.GetSha256(), hex.EncodeToString(hasher.Sum(nil))) {
			return nil, status.Error(codes.InvalidArgument, "artifact sha256 does not match provided sha256")
		}
		if _, err := staged.Seek(0, io.SeekStart); err != nil {
			return nil, status.Error(codes.Internal, "failed to read staged release artifact")
		}
		putArtifact = func() error {
			_, err := s.blobs.Put(ctx, filePath, staged)
			return err
		}
	}

	record, appName, err := s.prepareRelease(ctx, cloned, filePath)
	if err != nil {
		return nil, err
	}
	created, err := s.commitRelease(ctx, record, appName, putArtifact)
	if err != nil {
		return nil, err
	}
	return releaseToProto(created), nil
}

func (s *Service) publishReleaseInternal(ctx context.Context, rel *idv1.AppRelease, filePath string) (*ReleaseRecord, error) {
	record, appName, err := s.prepareRelease(ctx, rel, filePath)
	if err != nil {
		return nil, err
	}
	return s.commitRelease(ctx, record, appName, nil)
}

// PublishIBookGitHubRelease accepts only the external Android release from the
// GitHub Actions publisher after its dedicated HTTP authentication has succeeded.
func (s *Service) PublishIBookGitHubRelease(ctx context.Context, rel *idv1.AppRelease) (*idv1.AppRelease, error) {
	if rel.GetAppId() != ibookReleaseAppID || rel.GetPlatform() != idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID || len(rel.GetSignatureEd25519()) != 0 {
		return nil, status.Error(codes.InvalidArgument, "expected the OxwaldIBook Android release")
	}
	source := s.releaseTrust[releaseTarget{ibookReleaseAppID, rel.GetPlatform()}]
	if source.rsaKey == nil || source.downloadURL != ibookReleaseURL {
		return nil, status.Error(codes.FailedPrecondition, "OxwaldIBook Android release trust is not configured")
	}
	created, err := s.commitExternalRelease(ctx, rel, ibookReleaseAppID)
	if err != nil {
		return nil, err
	}
	return releaseToProto(created), nil
}

// PublishConfiguredGitHubRelease accepts an Ed25519 artifact checked by the
// protected GitHub release endpoint, then applies catalog and release trust.
func (s *Service) PublishConfiguredGitHubRelease(ctx context.Context, rel *idv1.AppRelease) (*idv1.AppRelease, error) {
	appID := rel.GetAppId()
	if appID == ibookReleaseAppID || !appIDRegexp.MatchString(appID) {
		return nil, status.Error(codes.InvalidArgument, "invalid configured release app")
	}
	source := s.releaseTrust[releaseTarget{appID, rel.GetPlatform()}]
	if len(source.ed25519Key) == 0 {
		return nil, status.Error(codes.FailedPrecondition, "configured GitHub release trust is missing")
	}
	record, err := s.commitExternalRelease(ctx, rel, appID)
	if err != nil {
		return nil, err
	}
	return releaseToProto(record), nil
}

func (s *Service) commitExternalRelease(ctx context.Context, rel *idv1.AppRelease, appID string) (*ReleaseRecord, error) {
	record, appName, err := s.prepareTrustedRelease(ctx, rel, "", appID)
	if err != nil {
		return nil, err
	}
	return s.commitRelease(ctx, record, appName, nil)
}

func (s *Service) commitRelease(ctx context.Context, record ReleaseRecord, appName string, putArtifact func() error) (*ReleaseRecord, error) {
	created, notices, err := s.store.CreateRelease(ctx, record, appName, putArtifact)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	s.deliverReleaseNotices(ctx, notices)
	return created, nil
}

// ReconcileIBookReleaseNotices checks an already published OxwaldIBook Android
// record against its configured RSA trust before repairing missing inbox rows.
func (s *Service) ReconcileIBookReleaseNotices(ctx context.Context, version string) (int, error) {
	const platform = idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID
	source := s.releaseTrust[releaseTarget{ibookReleaseAppID, platform}]
	if source.rsaKey == nil || source.downloadURL != ibookReleaseURL {
		return 0, status.Error(codes.FailedPrecondition, "OxwaldIBook Android release trust is not configured")
	}
	reconciler, ok := s.store.(interface {
		ReconcileReleaseNotices(context.Context, ReleaseRecord, string) ([]ReleaseNotice, error)
	})
	if !ok {
		return 0, status.Error(codes.FailedPrecondition, "release notice reconciliation is not available")
	}
	app, err := s.store.GetApp(ctx, ibookReleaseAppID)
	if err != nil {
		return 0, mapStoreErr(err)
	}
	releases, err := s.store.ListReleases(ctx, ibookReleaseAppID, platform)
	if err != nil {
		return 0, mapStoreErr(err)
	}
	for _, release := range releases {
		if release.Version != version {
			continue
		}
		if release.FilePath != "" || release.BuildNumber <= 0 {
			return 0, status.Error(codes.FailedPrecondition, "stored OxwaldIBook release is invalid")
		}
		if err := s.releaseTrust.verify(*release); err != nil {
			return 0, err
		}
		notices, err := reconciler.ReconcileReleaseNotices(ctx, *release, app.Manifest.GetName())
		if err != nil {
			return 0, mapStoreErr(err)
		}
		s.deliverReleaseNotices(ctx, notices)
		return len(notices), nil
	}
	return 0, status.Error(codes.NotFound, "OxwaldIBook Android release was not found")
}

func (s *Service) deliverReleaseNotices(ctx context.Context, notices []ReleaseNotice) {
	if s.deliverReleaseNotice == nil {
		return
	}
	for _, notice := range notices {
		s.deliverReleaseNotice(ctx, notice)
	}
}

func (s *Service) prepareRelease(ctx context.Context, rel *idv1.AppRelease, filePath string) (record ReleaseRecord, appName string, err error) {
	principal, err := requireEcosystem(ctx)
	if err != nil {
		return record, "", err
	}
	appID := strings.TrimSpace(rel.GetAppId())
	if !appIDRegexp.MatchString(appID) {
		return record, "", status.Error(codes.InvalidArgument, "invalid app_id")
	}
	if principal.AppID != appID || s.releaseOwner == nil || !s.releaseOwner(ctx) {
		return record, "", status.Error(codes.PermissionDenied, "an active owner token for the release app is required")
	}
	return s.prepareTrustedRelease(ctx, rel, filePath, appID)
}

func (s *Service) prepareTrustedRelease(ctx context.Context, rel *idv1.AppRelease, filePath, appID string) (record ReleaseRecord, appName string, err error) {
	if !knownReleasePlatform(rel.GetPlatform()) {
		return record, "", status.Error(codes.InvalidArgument, "platform is required")
	}
	version := strings.TrimPrefix(strings.TrimSpace(rel.GetVersion()), "v")
	if _, err := ParseSemVer(version); err != nil {
		return record, "", status.Error(codes.InvalidArgument, "version must be valid SemVer")
	}
	if rel.GetBuildNumber() <= 0 {
		return record, "", status.Error(codes.InvalidArgument, "build_number must be > 0")
	}
	sha := strings.ToLower(strings.TrimSpace(rel.GetSha256()))
	if !sha256HexRegexp.MatchString(sha) {
		return record, "", status.Error(codes.InvalidArgument, "sha256 must be a 64-character hex string")
	}
	dlURL := strings.TrimSpace(rel.GetDownloadUrl())
	app, err := s.store.GetApp(ctx, appID)
	if err != nil {
		return record, "", mapStoreErr(err)
	}
	if app.Tier != idv1.AppTier_APP_TIER_ECOSYSTEM || !manifestSupportsPlatform(app.Manifest, rel.GetPlatform()) {
		return record, "", status.Error(codes.FailedPrecondition, "release platform is not registered for this ecosystem app")
	}
	record = ReleaseRecord{
		ID:               uuid.NewString(),
		AppID:            appID,
		Platform:         rel.GetPlatform(),
		Version:          version,
		BuildNumber:      rel.GetBuildNumber(),
		FilePath:         filePath,
		DownloadURL:      dlURL,
		SHA256:           sha,
		SignatureEd25519: append([]byte(nil), rel.GetSignatureEd25519()...),
		Changelog:        rel.GetChangelog(),
		PublishedAt:      s.now().UTC().Truncate(time.Microsecond),
	}
	source, digest, err := s.releaseTrust.sourceFor(record)
	if err != nil {
		return record, "", err
	}
	if source.rsaKey != nil {
		if filePath != "" || len(record.SignatureEd25519) != 0 {
			return record, "", status.Error(codes.InvalidArgument, "OxwaldIBook requires the detached GitHub RSA signature")
		}
		record.RSASignature, err = s.resolveReleaseRSASignature(ctx, record)
		if err != nil {
			return record, "", err
		}
	}
	if err := source.verifySignature(record, digest); err != nil {
		return record, "", err
	}
	return record, app.Manifest.GetName(), nil
}

func (s *Service) resolveReleaseRSASignature(ctx context.Context, release ReleaseRecord) ([]byte, error) {
	previous, err := s.store.ListReleases(ctx, release.AppID, release.Platform)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	for _, existing := range previous {
		if existing.Version == release.Version {
			release.RSASignature = existing.RSASignature
			if _, err := checkReleaseOrder([]*ReleaseRecord{existing}, release); err != nil {
				return nil, mapStoreErr(err)
			}
			return release.RSASignature, nil
		}
	}
	if _, err := checkReleaseOrder(previous, release); err != nil {
		return nil, mapStoreErr(err)
	}
	return s.fetchReleaseRSASignature(ctx, release.DownloadURL)
}

// UpsertApp creates or updates an application manifest and OAuth client entry (Admin CRUD helper).
func (s *Service) UpsertApp(ctx context.Context, app AppRecord) (*idv1.AppManifest, error) {
	app.AppID = strings.TrimSpace(app.AppID)
	if !appIDRegexp.MatchString(app.AppID) {
		return nil, status.Error(codes.InvalidArgument, "invalid app_id")
	}
	if app.Tier != idv1.AppTier_APP_TIER_ECOSYSTEM && app.Tier != idv1.AppTier_APP_TIER_EXTERNAL {
		return nil, status.Error(codes.InvalidArgument, "tier must be ECOSYSTEM or EXTERNAL")
	}

	saved, err := s.store.UpsertApp(ctx, app)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return proto.Clone(saved.Manifest).(*idv1.AppManifest), nil
}

// DeleteApp removes an application from the catalog (Admin CRUD helper).
func (s *Service) DeleteApp(ctx context.Context, appID string) error {
	appID = strings.TrimSpace(appID)
	if appID == "" {
		return status.Error(codes.InvalidArgument, "app_id is required")
	}
	if err := s.store.DeleteApp(ctx, appID); err != nil {
		return mapStoreErr(err)
	}
	return nil
}

// ListReleases returns all published releases for an app, optionally filtered by platform (Admin CRUD helper).
func (s *Service) ListReleases(ctx context.Context, appID string, platform idv1.DevicePlatform) ([]*idv1.AppRelease, error) {
	appID = strings.TrimSpace(appID)
	if appID == "" {
		return nil, status.Error(codes.InvalidArgument, "app_id is required")
	}
	rels, err := s.store.ListReleases(ctx, appID, platform)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	out := make([]*idv1.AppRelease, 0, len(rels))
	for _, r := range rels {
		out = append(out, releaseToProto(r))
	}
	return out, nil
}

func sanitizeFilename(name string) string {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(name), "\\", "/"))
	if base == "" || base == "." || base == "/" {
		return "artifact.bin"
	}
	return base
}

func mapStoreErr(err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, ErrReleaseExists):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, ErrReleaseDowngrade):
		return status.Error(codes.FailedPrecondition, err.Error())
	default:
		return status.Error(codes.Internal, "internal apps store error")
	}
}

func releaseToProto(r *ReleaseRecord) *idv1.AppRelease {
	if r == nil {
		return nil
	}
	out := &idv1.AppRelease{
		AppId:            r.AppID,
		Platform:         r.Platform,
		Version:          r.Version,
		BuildNumber:      r.BuildNumber,
		DownloadUrl:      r.DownloadURL,
		Sha256:           r.SHA256,
		SignatureEd25519: append([]byte(nil), r.SignatureEd25519...),
		Changelog:        r.Changelog,
	}
	if !r.PublishedAt.IsZero() {
		out.PublishedAt = timestamppb.New(r.PublishedAt)
	}
	return out
}
