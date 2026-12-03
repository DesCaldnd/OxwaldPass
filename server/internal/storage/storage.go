package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrNotFound is returned when a requested blob does not exist.
	ErrNotFound = errors.New("storage: blob not found")
	// ErrInvalidKey is returned when a blob key is empty, absolute, or attempts path traversal.
	ErrInvalidKey = errors.New("storage: invalid blob key")
)

// BlobInfo describes metadata for a stored blob.
type BlobInfo struct {
	Key     string
	Size    int64
	ModTime time.Time
}

// BlobStore abstracts binary blob storage (Vault blobs and app release binaries).
type BlobStore interface {
	Put(ctx context.Context, key string, r io.Reader) (int64, error)
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	Stat(ctx context.Context, key string) (BlobInfo, error)
}

// LocalHDDStore stores blobs on a local filesystem directory (e.g. RAID1 HDD mount)
// using atomic temp-file + rename writes and strict path-traversal checks.
type LocalHDDStore struct {
	rootAbs string
}

// NewLocalHDDStore initializes a LocalHDDStore rooted at rootDir, creating it if needed.
func NewLocalHDDStore(rootDir string) (*LocalHDDStore, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, fmt.Errorf("storage: rootDir must not be empty")
	}
	abs, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("storage: resolve rootDir: %w", err)
	}
	if err := os.MkdirAll(abs, 0o750); err != nil {
		return nil, fmt.Errorf("storage: create rootDir %q: %w", abs, err)
	}
	return &LocalHDDStore{rootAbs: abs}, nil
}

// RootDir returns the absolute root directory of the store.
func (s *LocalHDDStore) RootDir() string {
	return s.rootAbs
}

// Put writes the contents of r to key atomically using a temporary file in the
// destination directory followed by fsync and rename.
func (s *LocalHDDStore) Put(ctx context.Context, key string, r io.Reader) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if r == nil {
		return 0, fmt.Errorf("storage: reader must not be nil")
	}
	target, err := s.resolvePath(key)
	if err != nil {
		return 0, err
	}

	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return 0, fmt.Errorf("storage: create parent dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return 0, fmt.Errorf("storage: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	written, err := copyWithContext(ctx, tmp, r)
	if err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return 0, fmt.Errorf("storage: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return 0, fmt.Errorf("storage: close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o640); err != nil {
		return 0, fmt.Errorf("storage: chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return 0, fmt.Errorf("storage: atomic rename: %w", err)
	}

	cleanup = false
	return written, nil
}

// Get opens the blob at key for reading.
func (s *LocalHDDStore) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	target, err := s.resolvePath(key)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("storage: stat blob: %w", err)
	}
	if info.IsDir() {
		return nil, ErrInvalidKey
	}
	f, err := os.Open(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("storage: open blob: %w", err)
	}
	return f, nil
}

// Delete removes the blob at key. Returns ErrNotFound if it does not exist.
func (s *LocalHDDStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target, err := s.resolvePath(key)
	if err != nil {
		return err
	}
	info, err := os.Stat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return fmt.Errorf("storage: stat before delete: %w", err)
	}
	if info.IsDir() {
		return ErrInvalidKey
	}
	if err := os.Remove(target); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return fmt.Errorf("storage: delete blob: %w", err)
	}
	return nil
}

// Stat returns metadata for the blob at key.
func (s *LocalHDDStore) Stat(ctx context.Context, key string) (BlobInfo, error) {
	if err := ctx.Err(); err != nil {
		return BlobInfo{}, err
	}
	target, err := s.resolvePath(key)
	if err != nil {
		return BlobInfo{}, err
	}
	info, err := os.Stat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return BlobInfo{}, ErrNotFound
		}
		return BlobInfo{}, fmt.Errorf("storage: stat blob: %w", err)
	}
	if info.IsDir() {
		return BlobInfo{}, ErrInvalidKey
	}
	return BlobInfo{
		Key:     key,
		Size:    info.Size(),
		ModTime: info.ModTime(),
	}, nil
}

// resolvePath validates key and returns an absolute path guaranteed to stay inside s.rootAbs.
func (s *LocalHDDStore) resolvePath(key string) (string, error) {
	if key == "" || strings.TrimSpace(key) != key {
		return "", ErrInvalidKey
	}
	if strings.ContainsRune(key, '\x00') || strings.ContainsRune(key, '\\') {
		return "", ErrInvalidKey
	}
	if strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return "", ErrInvalidKey
	}
	if strings.ContainsRune(key, ':') {
		// Disallow Windows drive letters and alternate data streams.
		return "", ErrInvalidKey
	}

	parts := strings.Split(key, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", ErrInvalidKey
		}
	}

	joined := filepath.Join(append([]string{s.rootAbs}, parts...)...)
	targetAbs, err := filepath.Abs(joined)
	if err != nil {
		return "", ErrInvalidKey
	}
	rel, err := filepath.Rel(s.rootAbs, targetAbs)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", ErrInvalidKey
	}
	return targetAbs, nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, fmt.Errorf("storage: write temp file: %w", werr)
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, fmt.Errorf("storage: read source: %w", rerr)
		}
	}
}
