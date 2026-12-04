package apps

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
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
	store           Store
	blobs           storage.BlobStore
	baseDownloadURL string
	now             func() time.Time
}

// NewService constructs an AppsService backed by store.
func NewService(store Store, opts ...Option) *Service {
	s := &Service{
		store:           store,
		baseDownloadURL: "https://oxwald.ru/pass/releases",
		now:             func() time.Time { return time.Now().UTC() },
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
	for _, inst := range req.GetInstalled() {
		appID := strings.TrimSpace(inst.GetAppId())
		plat := inst.GetPlatform()
		if appID == "" || plat == idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED {
			continue
		}

		rels, err := s.store.ListReleases(ctx, appID, plat)
		if err != nil {
			return nil, mapStoreErr(err)
		}
		latest := selectLatestRelease(rels)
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

	rels, err := s.store.ListReleases(ctx, strings.TrimSpace(appID), platform)
	if err != nil {
		return nil, false, mapStoreErr(err)
	}
	latest := selectLatestRelease(rels)
	if latest == nil {
		return nil, false, nil
	}

	baseline := &ReleaseRecord{
		Version:     currentVersion,
		BuildNumber: currentBuildNumber,
	}
	if IsNewerRelease(latest, baseline) {
		return releaseToProto(latest), true, nil
	}
	return nil, false, nil
}

// PublishRelease publishes a new release metadata record (supporting external download URLs such as GitHub Releases).
// Restricted to ECOSYSTEM tier applications.
func (s *Service) PublishRelease(ctx context.Context, req *idv1.PublishReleaseRequest) (*idv1.PublishReleaseResponse, error) {
	if _, err := requireEcosystem(ctx); err != nil {
		return nil, err
	}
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
	if _, err := requireEcosystem(ctx); err != nil {
		return nil, err
	}
	if rel == nil {
		return nil, status.Error(codes.InvalidArgument, "release is required")
	}

	cloned := proto.Clone(rel).(*idv1.AppRelease)
	var filePath string

	if artifact != nil {
		if s.blobs == nil {
			return nil, status.Error(codes.FailedPrecondition, "blob storage is not configured")
		}
		appID := strings.TrimSpace(cloned.GetAppId())
		version := strings.TrimSpace(cloned.GetVersion())
		if !appIDRegexp.MatchString(appID) {
			return nil, status.Error(codes.InvalidArgument, "invalid app_id")
		}
		if _, err := ParseSemVer(version); err != nil {
			return nil, status.Error(codes.InvalidArgument, "version must be valid SemVer")
		}
		if cloned.GetPlatform() == idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED {
			return nil, status.Error(codes.InvalidArgument, "platform is required")
		}

		cleanName := sanitizeFilename(filename)
		blobKey := fmt.Sprintf("releases/%s/%s/%s/%s", appID, strings.ToLower(platformToDB(cloned.GetPlatform())), version, cleanName)

		hasher := sha256.New()
		tee := io.TeeReader(artifact, hasher)
		if _, err := s.blobs.Put(ctx, blobKey, tee); err != nil {
			return nil, status.Errorf(codes.Internal, "failed to store release artifact: %v", err)
		}

		computedSHA := hex.EncodeToString(hasher.Sum(nil))
		if providedSHA := strings.ToLower(strings.TrimSpace(cloned.GetSha256())); providedSHA != "" && providedSHA != computedSHA {
			_ = s.blobs.Delete(ctx, blobKey)
			return nil, status.Error(codes.InvalidArgument, "artifact sha256 does not match provided sha256")
		}
		cloned.Sha256 = computedSHA
		filePath = blobKey
		if strings.TrimSpace(cloned.GetDownloadUrl()) == "" && s.baseDownloadURL != "" {
			cloned.DownloadUrl = s.baseDownloadURL + "/" + blobKey
		}
	}

	created, err := s.publishReleaseInternal(ctx, cloned, filePath)
	if err != nil {
		if filePath != "" && s.blobs != nil {
			_ = s.blobs.Delete(ctx, filePath)
		}
		return nil, err
	}
	return releaseToProto(created), nil
}

func (s *Service) publishReleaseInternal(ctx context.Context, rel *idv1.AppRelease, filePath string) (*ReleaseRecord, error) {
	appID := strings.TrimSpace(rel.GetAppId())
	if !appIDRegexp.MatchString(appID) {
		return nil, status.Error(codes.InvalidArgument, "invalid app_id")
	}
	if rel.GetPlatform() == idv1.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED {
		return nil, status.Error(codes.InvalidArgument, "platform is required")
	}
	version := strings.TrimSpace(rel.GetVersion())
	if _, err := ParseSemVer(version); err != nil {
		return nil, status.Error(codes.InvalidArgument, "version must be valid SemVer")
	}
	if rel.GetBuildNumber() <= 0 {
		return nil, status.Error(codes.InvalidArgument, "build_number must be > 0")
	}
	sha := strings.ToLower(strings.TrimSpace(rel.GetSha256()))
	if !sha256HexRegexp.MatchString(sha) {
		return nil, status.Error(codes.InvalidArgument, "sha256 must be a 64-character hex string")
	}
	dlURL := strings.TrimSpace(rel.GetDownloadUrl())
	if err := validateHTTPURL(dlURL); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}

	// Ensure the target application exists.
	if _, err := s.store.GetApp(ctx, appID); err != nil {
		return nil, mapStoreErr(err)
	}

	publishedAt := s.now()
	if rel.GetPublishedAt() != nil {
		publishedAt = rel.GetPublishedAt().AsTime().UTC()
	}

	created, err := s.store.CreateRelease(ctx, ReleaseRecord{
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
		PublishedAt:      publishedAt,
	})
	if err != nil {
		return nil, mapStoreErr(err)
	}
	return created, nil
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

func selectLatestRelease(rels []*ReleaseRecord) *ReleaseRecord {
	var best *ReleaseRecord
	for _, r := range rels {
		if IsNewerRelease(r, best) {
			best = r
		}
	}
	return best
}

func validateHTTPURL(raw string) error {
	if raw == "" {
		return errors.New("download_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("download_url is not a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("download_url must use http or https scheme")
	}
	if u.Host == "" {
		return errors.New("download_url must include host")
	}
	return nil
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
