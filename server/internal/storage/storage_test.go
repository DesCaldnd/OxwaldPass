package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalHDDStoreCRUDAndOverwrite(t *testing.T) {
	root := t.TempDir()
	store, err := NewLocalHDDStore(root)
	if err != nil {
		t.Fatalf("NewLocalHDDStore error: %v", err)
	}

	ctx := context.Background()
	key := "vault/user-123/oxwald.player/settings.enc"
	payload1 := []byte("encrypted-vault-payload-v1")

	n, err := store.Put(ctx, key, bytes.NewReader(payload1))
	if err != nil {
		t.Fatalf("Put v1 error: %v", err)
	}
	if n != int64(len(payload1)) {
		t.Fatalf("Put written = %d, want %d", n, len(payload1))
	}

	info, err := store.Stat(ctx, key)
	if err != nil {
		t.Fatalf("Stat error: %v", err)
	}
	if info.Key != key || info.Size != int64(len(payload1)) || info.ModTime.IsZero() {
		t.Fatalf("unexpected BlobInfo: %+v", info)
	}

	rc, err := store.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll error: %v", err)
	}
	if !bytes.Equal(got, payload1) {
		t.Fatalf("Get payload = %q, want %q", got, payload1)
	}

	// Atomic overwrite of existing key
	payload2 := []byte("encrypted-vault-payload-v2-longer")
	n2, err := store.Put(ctx, key, bytes.NewReader(payload2))
	if err != nil {
		t.Fatalf("Put v2 overwrite error: %v", err)
	}
	if n2 != int64(len(payload2)) {
		t.Fatalf("Put v2 written = %d, want %d", n2, len(payload2))
	}

	rc2, err := store.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get v2 error: %v", err)
	}
	got2, err := io.ReadAll(rc2)
	_ = rc2.Close()
	if err != nil {
		t.Fatalf("ReadAll v2 error: %v", err)
	}
	if !bytes.Equal(got2, payload2) {
		t.Fatalf("Get v2 payload = %q, want %q", got2, payload2)
	}

	// Verify no leftover .tmp-* files in destination directory
	entries, err := os.ReadDir(filepath.Join(root, "vault", "user-123", "oxwald.player"))
	if err != nil {
		t.Fatalf("ReadDir error: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file found: %s", e.Name())
		}
	}

	// Delete
	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("Delete error: %v", err)
	}
	if _, err := store.Stat(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Stat after Delete = %v, want ErrNotFound", err)
	}
	if _, err := store.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete = %v, want ErrNotFound", err)
	}
	if err := store.Delete(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete = %v, want ErrNotFound", err)
	}
}

func TestLocalHDDStorePathTraversalRejected(t *testing.T) {
	store, err := NewLocalHDDStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalHDDStore error: %v", err)
	}
	ctx := context.Background()

	badKeys := []string{
		"",
		"   ",
		".",
		"..",
		"../outside",
		"vault/../../outside",
		"vault/./file",
		"/etc/passwd",
		"vault/trailing/",
		"vault//double",
		`vault\backslash`,
		"C:/Windows/win.ini",
		"vault/null\x00byte",
		" leading-space",
		"trailing-space ",
	}

	for _, key := range badKeys {
		t.Run("key="+key, func(t *testing.T) {
			if _, err := store.Put(ctx, key, bytes.NewReader([]byte("x"))); !errors.Is(err, ErrInvalidKey) {
				t.Errorf("Put(%q) = %v, want ErrInvalidKey", key, err)
			}
			if _, err := store.Get(ctx, key); !errors.Is(err, ErrInvalidKey) {
				t.Errorf("Get(%q) = %v, want ErrInvalidKey", key, err)
			}
			if _, err := store.Stat(ctx, key); !errors.Is(err, ErrInvalidKey) {
				t.Errorf("Stat(%q) = %v, want ErrInvalidKey", key, err)
			}
			if err := store.Delete(ctx, key); !errors.Is(err, ErrInvalidKey) {
				t.Errorf("Delete(%q) = %v, want ErrInvalidKey", key, err)
			}
		})
	}
}

func TestLocalHDDStorePutCleansUpTempOnError(t *testing.T) {
	root := t.TempDir()
	store, err := NewLocalHDDStore(root)
	if err != nil {
		t.Fatalf("NewLocalHDDStore error: %v", err)
	}

	// Test cancelled context cleans up temp file and does not create target
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.Put(ctx, "releases/app.apk", bytes.NewReader([]byte("abc"))); !errors.Is(err, context.Canceled) {
		t.Fatalf("Put with canceled ctx = %v, want context.Canceled", err)
	}

	// Test reader failure cleans up temp file
	errBoom := errors.New("boom")
	if _, err := store.Put(context.Background(), "releases/broken.apk", failingReader{err: errBoom}); !errors.Is(err, errBoom) {
		t.Fatalf("Put with failing reader = %v, want %v", err, errBoom)
	}
	if _, err := store.Stat(context.Background(), "releases/broken.apk"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected broken.apk not to exist, got %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(root, "releases"))
	if err != nil {
		t.Fatalf("ReadDir error: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 leftover files in releases/, got %d", len(entries))
	}
}

type failingReader struct {
	err error
}

func (f failingReader) Read([]byte) (int, error) {
	return 0, f.err
}
