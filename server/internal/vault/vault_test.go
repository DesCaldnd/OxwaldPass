package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sort"
	"sync"
	"testing"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/storage"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type memKey struct {
	userID  uuid.UUID
	appID   string
	slotKey string
}

type memStore struct {
	mu    sync.Mutex
	blobs map[memKey]BlobMeta
}

func newMemStore() *memStore {
	return &memStore{blobs: make(map[memKey]BlobMeta)}
}

func (m *memStore) GetMeta(_ context.Context, userID uuid.UUID, appID, slotKey string) (BlobMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blobs[memKey{userID, appID, slotKey}]
	if !ok {
		return BlobMeta{}, ErrNotFound
	}
	return b, nil
}

func (m *memStore) ListMeta(_ context.Context, userID uuid.UUID, appID string) ([]BlobMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []BlobMeta
	for k, b := range m.blobs {
		if k.userID == userID && k.appID == appID {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SlotKey < out[j].SlotKey })
	return out, nil
}

func (m *memStore) GetUserTotalBytes(_ context.Context, userID uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var total int64
	for k, b := range m.blobs {
		if k.userID == userID {
			total += b.SizeBytes
		}
	}
	return total, nil
}

func (m *memStore) UpsertMeta(_ context.Context, meta BlobMeta, expectedVersion int64) (BlobMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := memKey{meta.UserID, meta.AppID, meta.SlotKey}
	existing, exists := m.blobs[k]
	var curVer int64
	if exists {
		curVer = existing.Version
	}
	if expectedVersion != curVer {
		return BlobMeta{}, ErrVersionConflict
	}
	meta.Version = curVer + 1
	meta.UpdatedAt = time.Now().UTC()
	m.blobs[k] = meta
	return meta, nil
}

func (m *memStore) DeleteMeta(_ context.Context, userID uuid.UUID, appID, slotKey string, expectedVersion int64) (BlobMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := memKey{userID, appID, slotKey}
	existing, exists := m.blobs[k]
	if !exists {
		return BlobMeta{}, ErrNotFound
	}
	if expectedVersion > 0 && existing.Version != expectedVersion {
		return BlobMeta{}, ErrVersionConflict
	}
	delete(m.blobs, k)
	return existing, nil
}

// mockUploadStream implements grpc.ClientStreamingServer[idv1.UploadBlobRequest, idv1.UploadBlobResponse].
type mockUploadStream struct {
	grpc.ServerStream
	ctx  context.Context
	reqs []*idv1.UploadBlobRequest
	idx  int
	resp *idv1.UploadBlobResponse
}

func (s *mockUploadStream) Context() context.Context { return s.ctx }
func (s *mockUploadStream) SetHeader(metadata.MD) error  { return nil }
func (s *mockUploadStream) SendHeader(metadata.MD) error { return nil }
func (s *mockUploadStream) SetTrailer(metadata.MD)       {}
func (s *mockUploadStream) Recv() (*idv1.UploadBlobRequest, error) {
	if s.idx >= len(s.reqs) {
		return nil, io.EOF
	}
	r := s.reqs[s.idx]
	s.idx++
	return r, nil
}
func (s *mockUploadStream) SendAndClose(resp *idv1.UploadBlobResponse) error {
	s.resp = resp
	return nil
}

// mockDownloadStream implements grpc.ServerStreamingServer[idv1.DownloadBlobResponse].
type mockDownloadStream struct {
	grpc.ServerStream
	ctx   context.Context
	resps []*idv1.DownloadBlobResponse
}

func (s *mockDownloadStream) Context() context.Context { return s.ctx }
func (s *mockDownloadStream) SetHeader(metadata.MD) error  { return nil }
func (s *mockDownloadStream) SendHeader(metadata.MD) error { return nil }
func (s *mockDownloadStream) SetTrailer(metadata.MD)       {}
func (s *mockDownloadStream) Send(resp *idv1.DownloadBlobResponse) error {
	s.resps = append(s.resps, resp)
	return nil
}

func TestVaultUploadDownloadOptimisticLockingAndDelete(t *testing.T) {
	hdd, err := storage.NewLocalHDDStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalHDDStore: %v", err)
	}
	store := newMemStore()
	svc := NewService(store, hdd, WithDownloadChunkSize(16))

	userID := uuid.New()
	ctx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "oxwald-notes", Tier: TierEcosystem})

	// 1. Non-ECOSYSTEM tier rejected
	extCtx := WithCaller(context.Background(), Caller{UserID: userID, AppID: "external-app", Tier: "EXTERNAL"})
	if _, err := svc.GetVaultMeta(extCtx, &idv1.GetVaultMetaRequest{AppId: "external-app"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for EXTERNAL tier, got %v", err)
	}

	// 2. Upload v1 in 2 chunks
	payloadV1 := []byte("encrypted-ciphertext-payload-version-1-data!")
	nonce1 := []byte("0123456789ab")
	salt1 := []byte("kdf-salt-16bytes")

	upStream := &mockUploadStream{
		ctx: ctx,
		reqs: []*idv1.UploadBlobRequest{
			{Chunk: &idv1.VaultBlobChunk{
				AppId:           "oxwald-notes",
				SlotKey:         "main-db",
				ExpectedVersion: 0,
				ChunkIndex:      0,
				Ciphertext:      payloadV1[:20],
				Nonce:           nonce1,
				KdfSalt:         salt1,
			}},
			{Chunk: &idv1.VaultBlobChunk{
				AppId:      "oxwald-notes",
				SlotKey:    "main-db",
				ChunkIndex: 1,
				IsFinal:    true,
				Ciphertext: payloadV1[20:],
			}},
		},
	}
	if err := svc.UploadBlob(upStream); err != nil {
		t.Fatalf("UploadBlob v1 failed: %v", err)
	}
	expectedHash := sha256.Sum256(payloadV1)
	if upStream.resp.Meta.Version != 1 || upStream.resp.Meta.SizeBytes != int64(len(payloadV1)) || upStream.resp.Meta.Sha256 != hex.EncodeToString(expectedHash[:]) {
		t.Fatalf("unexpected v1 meta: %+v", upStream.resp.Meta)
	}

	// 3. GetVaultMeta (single and list)
	metaResp, err := svc.GetVaultMeta(ctx, &idv1.GetVaultMetaRequest{AppId: "oxwald-notes", SlotKey: "main-db"})
	if err != nil || len(metaResp.Blobs) != 1 || metaResp.Blobs[0].Version != 1 {
		t.Fatalf("GetVaultMeta failed: resp=%+v err=%v", metaResp, err)
	}

	// 4. DownloadBlob streams exact encrypted bytes in 16-byte chunks
	dlStream := &mockDownloadStream{ctx: ctx}
	if err := svc.DownloadBlob(&idv1.DownloadBlobRequest{AppId: "oxwald-notes", SlotKey: "main-db"}, dlStream); err != nil {
		t.Fatalf("DownloadBlob failed: %v", err)
	}
	var got bytes.Buffer
	for _, r := range dlStream.resps {
		got.Write(r.Chunk.Ciphertext)
	}
	if !bytes.Equal(got.Bytes(), payloadV1) {
		t.Fatalf("downloaded bytes mismatch: got %q want %q", got.Bytes(), payloadV1)
	}
	if !bytes.Equal(dlStream.resps[0].Chunk.Nonce, nonce1) || !bytes.Equal(dlStream.resps[0].Chunk.KdfSalt, salt1) {
		t.Fatalf("nonce/salt mismatch on download")
	}

	// 5. DownloadBlob with IfVersionNe == 1 skips download
	dlSkip := &mockDownloadStream{ctx: ctx}
	if err := svc.DownloadBlob(&idv1.DownloadBlobRequest{AppId: "oxwald-notes", SlotKey: "main-db", IfVersionNe: 1}, dlSkip); err != nil {
		t.Fatalf("DownloadBlob skip failed: %v", err)
	}
	if len(dlSkip.resps) != 0 {
		t.Fatalf("expected 0 chunks when IfVersionNe matches, got %d", len(dlSkip.resps))
	}

	// 6. Optimistic locking conflict on upload (expected_version = 0 when current is 1)
	conflictStream := &mockUploadStream{
		ctx: ctx,
		reqs: []*idv1.UploadBlobRequest{
			{Chunk: &idv1.VaultBlobChunk{
				AppId:           "oxwald-notes",
				SlotKey:         "main-db",
				ExpectedVersion: 0,
				IsFinal:         true,
				Ciphertext:      []byte("stale-write"),
				Nonce:           nonce1,
				KdfSalt:         salt1,
			}},
		},
	}
	if err := svc.UploadBlob(conflictStream); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition on version conflict, got %v", err)
	}

	// 7. Valid update v1 -> v2
	payloadV2 := []byte("encrypted-v2-payload")
	upV2 := &mockUploadStream{
		ctx: ctx,
		reqs: []*idv1.UploadBlobRequest{
			{Chunk: &idv1.VaultBlobChunk{
				AppId:           "oxwald-notes",
				SlotKey:         "main-db",
				ExpectedVersion: 1,
				IsFinal:         true,
				Ciphertext:      payloadV2,
				Nonce:           []byte("nonce-v2-123"),
				KdfSalt:         salt1,
			}},
		},
	}
	if err := svc.UploadBlob(upV2); err != nil {
		t.Fatalf("UploadBlob v2 failed: %v", err)
	}
	if upV2.resp.Meta.Version != 2 {
		t.Fatalf("expected version 2, got %d", upV2.resp.Meta.Version)
	}

	// 8. DeleteBlob version conflict -> FailedPrecondition
	if _, err := svc.DeleteBlob(ctx, &idv1.DeleteBlobRequest{AppId: "oxwald-notes", SlotKey: "main-db", ExpectedVersion: 1}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition on delete conflict, got %v", err)
	}

	// 9. Valid DeleteBlob removes metadata and HDD file
	delResp, err := svc.DeleteBlob(ctx, &idv1.DeleteBlobRequest{AppId: "oxwald-notes", SlotKey: "main-db", ExpectedVersion: 2})
	if err != nil || !delResp.Deleted {
		t.Fatalf("DeleteBlob failed: resp=%+v err=%v", delResp, err)
	}
	if _, err := svc.GetVaultMeta(ctx, &idv1.GetVaultMetaRequest{AppId: "oxwald-notes", SlotKey: "main-db"}); status.Code(err) != codes.NotFound {
		t.Fatalf("expected NotFound after delete, got %v", err)
	}
}

func TestVaultQuotaAndIsolation(t *testing.T) {
	hdd, err := storage.NewLocalHDDStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalHDDStore: %v", err)
	}
	store := newMemStore()
	// Tight 64-byte per-user quota
	svc := NewService(store, hdd, WithUserQuotaBytes(64))

	userA := uuid.New()
	userB := uuid.New()
	ctxA := WithCaller(context.Background(), Caller{UserID: userA, AppID: "app-a", Tier: TierEcosystem})
	ctxB := WithCaller(context.Background(), Caller{UserID: userB, AppID: "app-a", Tier: TierEcosystem})

	// App isolation: app-a cannot access app-b's slot
	if _, err := svc.GetVaultMeta(ctxA, &idv1.GetVaultMetaRequest{AppId: "app-b", SlotKey: "secret"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for cross-app access, got %v", err)
	}

	// Upload 40 bytes for userA -> succeeds
	up1 := &mockUploadStream{
		ctx: ctxA,
		reqs: []*idv1.UploadBlobRequest{
			{Chunk: &idv1.VaultBlobChunk{
				AppId:           "app-a",
				SlotKey:         "slot1",
				ExpectedVersion: 0,
				IsFinal:         true,
				Ciphertext:      bytes.Repeat([]byte("A"), 40),
				Nonce:           []byte("nonce1"),
				KdfSalt:         []byte("salt1"),
			}},
		},
	}
	if err := svc.UploadBlob(up1); err != nil {
		t.Fatalf("upload slot1 failed: %v", err)
	}

	// Upload 30 bytes to slot2 for userA -> 40 + 30 > 64 -> ResourceExhausted
	up2 := &mockUploadStream{
		ctx: ctxA,
		reqs: []*idv1.UploadBlobRequest{
			{Chunk: &idv1.VaultBlobChunk{
				AppId:           "app-a",
				SlotKey:         "slot2",
				ExpectedVersion: 0,
				IsFinal:         true,
				Ciphertext:      bytes.Repeat([]byte("B"), 30),
				Nonce:           []byte("nonce2"),
				KdfSalt:         []byte("salt2"),
			}},
		},
	}
	if err := svc.UploadBlob(up2); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted on quota breach, got %v", err)
	}

	// User isolation: userB cannot see userA's slot1
	if _, err := svc.GetVaultMeta(ctxB, &idv1.GetVaultMetaRequest{AppId: "app-a", SlotKey: "slot1"}); status.Code(err) != codes.NotFound {
		t.Fatalf("expected NotFound for userB reading userA slot, got %v", err)
	}
}
