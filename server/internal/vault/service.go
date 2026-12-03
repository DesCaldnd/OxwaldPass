package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/storage"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	DefaultUserQuotaBytes int64 = 500 * 1024 * 1024 // 500 MB
	DownloadChunkSize           = 64 * 1024         // 64 KiB
	TierEcosystem               = "ECOSYSTEM"
)

// Caller represents the authenticated principal invoking VaultService RPCs.
type Caller struct {
	UserID  uuid.UUID
	AppID   string
	Tier    string // ECOSYSTEM or EXTERNAL
	IsOwner bool
}

type callerCtxKey struct{}

// WithCaller attaches an authenticated Caller to ctx.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerCtxKey{}, c)
}

// CallerFromContext extracts the authenticated Caller from ctx.
func CallerFromContext(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerCtxKey{}).(Caller)
	return c, ok
}

// CallerExtractor allows cmd/server to plug in a custom JWT/interceptor extractor.
type CallerExtractor func(ctx context.Context) (Caller, error)

// Service implements idv1.VaultServiceServer.
type Service struct {
	idv1.UnimplementedVaultServiceServer

	store          Store
	blobs          storage.BlobStore
	userQuotaBytes int64
	chunkSize      int
	extractCaller  CallerExtractor
}

// Option configures a Vault Service.
type Option func(*Service)

// WithUserQuotaBytes sets the per-user storage quota in bytes (default 500 MB).
func WithUserQuotaBytes(bytes int64) Option {
	return func(s *Service) {
		if bytes > 0 {
			s.userQuotaBytes = bytes
		}
	}
}

// WithDownloadChunkSize sets the streaming download chunk size in bytes.
func WithDownloadChunkSize(size int) Option {
	return func(s *Service) {
		if size > 0 {
			s.chunkSize = size
		}
	}
}

// WithCallerExtractor overrides how caller identity is extracted from context.
func WithCallerExtractor(fn CallerExtractor) Option {
	return func(s *Service) {
		if fn != nil {
			s.extractCaller = fn
		}
	}
}

// NewService constructs a VaultServiceServer backed by Store (PostgreSQL) and storage.BlobStore (RAID1 HDD).
func NewService(store Store, blobs storage.BlobStore, opts ...Option) *Service {
	s := &Service{
		store:          store,
		blobs:          blobs,
		userQuotaBytes: DefaultUserQuotaBytes,
		chunkSize:      DownloadChunkSize,
	}
	s.extractCaller = func(ctx context.Context) (Caller, error) {
		c, ok := CallerFromContext(ctx)
		if !ok || c.UserID == uuid.Nil {
			return Caller{}, status.Error(codes.Unauthenticated, "missing authenticated caller")
		}
		return c, nil
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) requireEcosystemCaller(ctx context.Context) (Caller, error) {
	c, err := s.extractCaller(ctx)
	if err != nil {
		return Caller{}, err
	}
	if !strings.EqualFold(c.Tier, TierEcosystem) {
		return Caller{}, status.Error(codes.PermissionDenied, "Vault is restricted to ECOSYSTEM tier apps")
	}
	return c, nil
}

func resolveAppID(caller Caller, reqAppID string) (string, error) {
	appID := strings.TrimSpace(reqAppID)
	if appID == "" {
		appID = strings.TrimSpace(caller.AppID)
	}
	if appID == "" {
		return "", status.Error(codes.InvalidArgument, "app_id is required")
	}
	if !isSafeIdentifier(appID) {
		return "", status.Error(codes.InvalidArgument, "invalid app_id")
	}
	if caller.AppID != "" && !caller.IsOwner && appID != caller.AppID {
		return "", status.Error(codes.PermissionDenied, "cannot access vault slots belonging to another app")
	}
	return appID, nil
}

func validateSlotKey(slotKey string) (string, error) {
	slotKey = strings.TrimSpace(slotKey)
	if slotKey == "" {
		return "", status.Error(codes.InvalidArgument, "slot_key is required")
	}
	if !isSafeIdentifier(slotKey) {
		return "", status.Error(codes.InvalidArgument, "invalid slot_key")
	}
	return slotKey, nil
}

func isSafeIdentifier(s string) bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func blobStorageKey(userID uuid.UUID, appID, slotKey string) string {
	return fmt.Sprintf("vault/%s/%s/%s.blob", userID.String(), appID, slotKey)
}

func metaToProto(m BlobMeta, sha256Hex string) *idv1.VaultBlobMeta {
	return &idv1.VaultBlobMeta{
		AppId:     m.AppID,
		SlotKey:   m.SlotKey,
		Version:   m.Version,
		Nonce:     append([]byte(nil), m.Nonce...),
		KdfSalt:   append([]byte(nil), m.KDFSalt...),
		SizeBytes: m.SizeBytes,
		Sha256:    sha256Hex,
		UpdatedAt: timestamppb.New(m.UpdatedAt.UTC()),
	}
}

// GetVaultMeta implements idv1.VaultServiceServer.
func (s *Service) GetVaultMeta(ctx context.Context, req *idv1.GetVaultMetaRequest) (*idv1.GetVaultMetaResponse, error) {
	caller, err := s.requireEcosystemCaller(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}
	appID, err := resolveAppID(caller, req.AppId)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(req.SlotKey) != "" {
		slotKey, err := validateSlotKey(req.SlotKey)
		if err != nil {
			return nil, err
		}
		meta, err := s.store.GetMeta(ctx, caller.UserID, appID, slotKey)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil, status.Error(codes.NotFound, "vault blob not found")
			}
			return nil, status.Errorf(codes.Internal, "get vault meta: %v", err)
		}
		return &idv1.GetVaultMetaResponse{
			Blobs: []*idv1.VaultBlobMeta{metaToProto(meta, "")},
		}, nil
	}

	list, err := s.store.ListMeta(ctx, caller.UserID, appID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list vault meta: %v", err)
	}
	out := make([]*idv1.VaultBlobMeta, 0, len(list))
	for _, m := range list {
		out = append(out, metaToProto(m, ""))
	}
	return &idv1.GetVaultMetaResponse{Blobs: out}, nil
}

// UploadBlob implements idv1.VaultServiceServer (client-streaming).
func (s *Service) UploadBlob(stream grpc.ClientStreamingServer[idv1.UploadBlobRequest, idv1.UploadBlobResponse]) error {
	ctx := stream.Context()
	caller, err := s.requireEcosystemCaller(ctx)
	if err != nil {
		return err
	}

	var (
		appID           string
		slotKey         string
		expectedVersion int64
		nonce           []byte
		kdfSalt         []byte
		initialized     bool
		existingSize    int64
		maxAllowedSize  int64
		buf             bytes.Buffer
		hasher          = sha256.New()
	)

	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return status.Errorf(codes.Internal, "receive upload chunk: %v", err)
		}
		chunk := req.GetChunk()
		if chunk == nil {
			return status.Error(codes.InvalidArgument, "upload chunk must not be nil")
		}

		if !initialized {
			appID, err = resolveAppID(caller, chunk.AppId)
			if err != nil {
				return err
			}
			slotKey, err = validateSlotKey(chunk.SlotKey)
			if err != nil {
				return err
			}
			expectedVersion = chunk.ExpectedVersion
			if expectedVersion < 0 {
				return status.Error(codes.InvalidArgument, "expected_version must be >= 0")
			}
			nonce = append([]byte(nil), chunk.Nonce...)
			kdfSalt = append([]byte(nil), chunk.KdfSalt...)

			// Pre-check optimistic locking and quota before buffering full payload.
			existing, getErr := s.store.GetMeta(ctx, caller.UserID, appID, slotKey)
			if getErr != nil && !errors.Is(getErr, ErrNotFound) {
				return status.Errorf(codes.Internal, "check existing vault meta: %v", getErr)
			}
			if errors.Is(getErr, ErrNotFound) {
				if expectedVersion != 0 {
					return status.Errorf(codes.FailedPrecondition, "version conflict: slot does not exist, expected_version=%d", expectedVersion)
				}
				existingSize = 0
			} else {
				if existing.Version != expectedVersion {
					return status.Errorf(codes.FailedPrecondition, "version conflict: current=%d expected=%d", existing.Version, expectedVersion)
				}
				existingSize = existing.SizeBytes
			}

			totalUsed, err := s.store.GetUserTotalBytes(ctx, caller.UserID)
			if err != nil {
				return status.Errorf(codes.Internal, "check user vault quota: %v", err)
			}
			maxAllowedSize = s.userQuotaBytes - (totalUsed - existingSize)
			if maxAllowedSize < 0 {
				maxAllowedSize = 0
			}
			initialized = true
		} else {
			if len(nonce) == 0 && len(chunk.Nonce) > 0 {
				nonce = append([]byte(nil), chunk.Nonce...)
			}
			if len(kdfSalt) == 0 && len(chunk.KdfSalt) > 0 {
				kdfSalt = append([]byte(nil), chunk.KdfSalt...)
			}
		}

		if len(chunk.Ciphertext) > 0 {
			if int64(buf.Len())+int64(len(chunk.Ciphertext)) > maxAllowedSize {
				return status.Errorf(codes.ResourceExhausted, "user vault quota of %d bytes exceeded", s.userQuotaBytes)
			}
			_, _ = buf.Write(chunk.Ciphertext)
			_, _ = hasher.Write(chunk.Ciphertext)
		}

		if chunk.IsFinal {
			break
		}
	}

	if !initialized {
		return status.Error(codes.InvalidArgument, "upload stream contained no chunks")
	}
	if len(nonce) == 0 {
		return status.Error(codes.InvalidArgument, "nonce is required for encrypted vault blob")
	}
	if len(kdfSalt) == 0 {
		return status.Error(codes.InvalidArgument, "kdf_salt is required for encrypted vault blob")
	}

	// Write encrypted blob to a versioned staging/target key on RAID1 HDD first, then commit metadata.
	// Using a version-scoped path avoids corrupting the previous version if optimistic locking races.
	nextVersion := expectedVersion + 1
	storagePath := fmt.Sprintf("vault/%s/%s/%s.v%d.blob", caller.UserID.String(), appID, slotKey, nextVersion)
	written, err := s.blobs.Put(ctx, storagePath, bytes.NewReader(buf.Bytes()))
	if err != nil {
		return status.Errorf(codes.Internal, "store encrypted blob: %v", err)
	}

	// Remember previous storage path if updating so we can clean it up after commit.
	var prevStoragePath string
	if expectedVersion > 0 {
		if prev, err := s.store.GetMeta(ctx, caller.UserID, appID, slotKey); err == nil {
			prevStoragePath = prev.StoragePath
		}
	}

	saved, err := s.store.UpsertMeta(ctx, BlobMeta{
		UserID:      caller.UserID,
		AppID:       appID,
		SlotKey:     slotKey,
		SizeBytes:   written,
		StoragePath: storagePath,
		Nonce:       nonce,
		KDFSalt:     kdfSalt,
	}, expectedVersion)
	if err != nil {
		// Roll back newly written blob file on DB failure or version conflict.
		_ = s.blobs.Delete(ctx, storagePath)
		if errors.Is(err, ErrVersionConflict) {
			return status.Error(codes.FailedPrecondition, "vault blob version conflict")
		}
		return status.Errorf(codes.Internal, "save vault metadata: %v", err)
	}

	// Best-effort cleanup of superseded blob version on HDD.
	if prevStoragePath != "" && prevStoragePath != saved.StoragePath {
		_ = s.blobs.Delete(ctx, prevStoragePath)
	}

	shaHex := hex.EncodeToString(hasher.Sum(nil))
	return stream.SendAndClose(&idv1.UploadBlobResponse{
		Meta: metaToProto(saved, shaHex),
	})
}

// DownloadBlob implements idv1.VaultServiceServer (server-streaming).
func (s *Service) DownloadBlob(req *idv1.DownloadBlobRequest, stream grpc.ServerStreamingServer[idv1.DownloadBlobResponse]) error {
	ctx := stream.Context()
	caller, err := s.requireEcosystemCaller(ctx)
	if err != nil {
		return err
	}
	if req == nil {
		return status.Error(codes.InvalidArgument, "request must not be nil")
	}
	appID, err := resolveAppID(caller, req.AppId)
	if err != nil {
		return err
	}
	slotKey, err := validateSlotKey(req.SlotKey)
	if err != nil {
		return err
	}

	meta, err := s.store.GetMeta(ctx, caller.UserID, appID, slotKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return status.Error(codes.NotFound, "vault blob not found")
		}
		return status.Errorf(codes.Internal, "get vault meta: %v", err)
	}

	// Skip download if client already has this exact version.
	if req.IfVersionNe > 0 && req.IfVersionNe == meta.Version {
		return nil
	}

	rc, err := s.blobs.Get(ctx, meta.StoragePath)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return status.Error(codes.NotFound, "vault blob payload missing from storage")
		}
		return status.Errorf(codes.Internal, "open vault blob: %v", err)
	}
	defer rc.Close()

	buf := make([]byte, s.chunkSize)
	var chunkIndex uint64
	var sentAny bool
	updatedTS := timestamppb.New(meta.UpdatedAt.UTC())

	for {
		n, rerr := rc.Read(buf)
		if n > 0 {
			data := make([]byte, n)
			copy(data, buf[:n])
			isFinal := errors.Is(rerr, io.EOF)
			chunk := &idv1.VaultBlobChunk{
				AppId:      meta.AppID,
				SlotKey:    meta.SlotKey,
				Version:    meta.Version,
				ChunkIndex: chunkIndex,
				IsFinal:    isFinal,
				Ciphertext: data,
				SizeBytes:  meta.SizeBytes,
				UpdatedAt:  updatedTS,
			}
			if chunkIndex == 0 {
				chunk.Nonce = append([]byte(nil), meta.Nonce...)
				chunk.KdfSalt = append([]byte(nil), meta.KDFSalt...)
			}
			if err := stream.Send(&idv1.DownloadBlobResponse{Chunk: chunk}); err != nil {
				return err
			}
			chunkIndex++
			sentAny = true
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				if !sentAny {
					// Empty 0-byte blob: send a single final metadata chunk.
					return stream.Send(&idv1.DownloadBlobResponse{
						Chunk: &idv1.VaultBlobChunk{
							AppId:      meta.AppID,
							SlotKey:    meta.SlotKey,
							Version:    meta.Version,
							ChunkIndex: 0,
							IsFinal:    true,
							Nonce:      append([]byte(nil), meta.Nonce...),
							KdfSalt:    append([]byte(nil), meta.KDFSalt...),
							SizeBytes:  meta.SizeBytes,
							UpdatedAt:  updatedTS,
						},
					})
				}
				return nil
			}
			return status.Errorf(codes.Internal, "read vault blob: %v", rerr)
		}
	}
}

// DeleteBlob implements idv1.VaultServiceServer.
func (s *Service) DeleteBlob(ctx context.Context, req *idv1.DeleteBlobRequest) (*idv1.DeleteBlobResponse, error) {
	caller, err := s.requireEcosystemCaller(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request must not be nil")
	}
	appID, err := resolveAppID(caller, req.AppId)
	if err != nil {
		return nil, err
	}
	slotKey, err := validateSlotKey(req.SlotKey)
	if err != nil {
		return nil, err
	}

	deleted, err := s.store.DeleteMeta(ctx, caller.UserID, appID, slotKey, req.ExpectedVersion)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, status.Error(codes.NotFound, "vault blob not found")
		}
		if errors.Is(err, ErrVersionConflict) {
			return nil, status.Error(codes.FailedPrecondition, "vault blob version conflict")
		}
		return nil, status.Errorf(codes.Internal, "delete vault meta: %v", err)
	}

	if deleted.StoragePath != "" {
		if err := s.blobs.Delete(ctx, deleted.StoragePath); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return nil, status.Errorf(codes.Internal, "delete vault blob from storage: %v", err)
		}
	}

	return &idv1.DeleteBlobResponse{Deleted: true}, nil
}
