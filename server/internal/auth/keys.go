package auth

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNoActiveSigningKey = errors.New("auth: no active signing key")
	ErrSigningKeyNotFound = errors.New("auth: signing key not found")
)

// SigningKey represents an Ed25519 signing key persisted in signing_keys.
type SigningKey struct {
	KID        string
	Algorithm  string
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
	IsActive   bool
	CreatedAt  time.Time
	RotatedAt  *time.Time
	ExpiresAt  *time.Time
}

// JWK represents an Ed25519 public key in JSON Web Key format matching OxwaldApi/go/auth/jwks.go.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

// JWKSDocument represents a JSON Web Key Set document.
type JWKSDocument struct {
	Keys []JWK `json:"keys"`
}

// SigningKeyStore persists and loads signing keys.
type SigningKeyStore interface {
	ListSigningKeys(ctx context.Context) ([]SigningKey, error)
	SaveSigningKey(ctx context.Context, key SigningKey) error
	DeactivateAllSigningKeys(ctx context.Context, rotatedAt time.Time, expiresAt *time.Time) error
}

// KeyManager manages Ed25519 signing keys, rotation, lookup, and JWKS serialization.
type KeyManager struct {
	store SigningKeyStore
	now   func() time.Time

	mu     sync.RWMutex
	keys   map[string]SigningKey
	active string
}

// NewKeyManager constructs a KeyManager backed by store.
// If store is nil, an in-memory store is used.
func NewKeyManager(store SigningKeyStore) *KeyManager {
	if store == nil {
		store = NewMemorySigningKeyStore()
	}
	return &KeyManager{
		store: store,
		now:   time.Now,
		keys:  make(map[string]SigningKey),
	}
}

// SetClock overrides the clock used by KeyManager (primarily for tests).
func (m *KeyManager) SetClock(now func() time.Time) {
	if now != nil {
		m.mu.Lock()
		m.now = now
		m.mu.Unlock()
	}
}

// LoadOrInit loads signing keys from the store; if no active key exists, it generates and persists one.
func (m *KeyManager) LoadOrInit(ctx context.Context) error {
	keys, err := m.store.ListSigningKeys(ctx)
	if err != nil {
		return fmt.Errorf("auth: list signing keys: %w", err)
	}

	now := m.now()
	loaded := make(map[string]SigningKey, len(keys))
	var activeKey *SigningKey

	for _, k := range keys {
		if k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
			continue
		}
		loaded[k.KID] = k
		if k.IsActive {
			if activeKey == nil || k.CreatedAt.After(activeKey.CreatedAt) {
				cp := k
				activeKey = &cp
			}
		}
	}

	if activeKey == nil {
		generated, err := generateEd25519SigningKey(now)
		if err != nil {
			return err
		}
		if err := m.store.SaveSigningKey(ctx, generated); err != nil {
			return fmt.Errorf("auth: save initial signing key: %w", err)
		}
		loaded[generated.KID] = generated
		activeKey = &generated
	}

	m.mu.Lock()
	m.keys = loaded
	m.active = activeKey.KID
	m.mu.Unlock()
	return nil
}

// Rotate deactivates previous active keys (with an optional grace period for verification)
// and generates a new active Ed25519 signing key.
func (m *KeyManager) Rotate(ctx context.Context, gracePeriod time.Duration) (SigningKey, error) {
	now := m.now()
	var prevExpires *time.Time
	if gracePeriod > 0 {
		exp := now.Add(gracePeriod)
		prevExpires = &exp
	}

	if err := m.store.DeactivateAllSigningKeys(ctx, now, prevExpires); err != nil {
		return SigningKey{}, fmt.Errorf("auth: deactivate previous signing keys: %w", err)
	}

	next, err := generateEd25519SigningKey(now)
	if err != nil {
		return SigningKey{}, err
	}
	if err := m.store.SaveSigningKey(ctx, next); err != nil {
		return SigningKey{}, fmt.Errorf("auth: save rotated signing key: %w", err)
	}

	m.mu.Lock()
	for kid, k := range m.keys {
		if k.IsActive {
			k.IsActive = false
			rot := now
			k.RotatedAt = &rot
			if prevExpires != nil {
				exp := *prevExpires
				k.ExpiresAt = &exp
			}
			m.keys[kid] = k
		}
	}
	m.keys[next.KID] = next
	m.active = next.KID
	m.mu.Unlock()

	return next, nil
}

// ActiveKey returns the currently active Ed25519 signing key.
func (m *KeyManager) ActiveKey() (SigningKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return SigningKey{}, ErrNoActiveSigningKey
	}
	k, ok := m.keys[m.active]
	if !ok {
		return SigningKey{}, ErrNoActiveSigningKey
	}
	return k, nil
}

// GetKey returns the Ed25519 public key for kid, satisfying OxwaldApi/go/auth.KeyProvider.
func (m *KeyManager) GetKey(_ context.Context, kid string) (crypto.PublicKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := m.now()

	if kid != "" {
		k, ok := m.keys[kid]
		if !ok {
			return nil, ErrSigningKeyNotFound
		}
		if k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
			return nil, ErrSigningKeyNotFound
		}
		return k.PublicKey, nil
	}

	if m.active != "" {
		if k, ok := m.keys[m.active]; ok {
			return k.PublicKey, nil
		}
	}
	return nil, ErrSigningKeyNotFound
}

// JWKS returns all non-expired public signing keys formatted as a JWKS document.
func (m *KeyManager) JWKS() JWKSDocument {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := m.now()

	ordered := make([]SigningKey, 0, len(m.keys))
	for _, k := range m.keys {
		if k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
			continue
		}
		ordered = append(ordered, k)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].IsActive != ordered[j].IsActive {
			return ordered[i].IsActive
		}
		return ordered[i].CreatedAt.After(ordered[j].CreatedAt)
	})

	doc := JWKSDocument{Keys: make([]JWK, 0, len(ordered))}
	for _, k := range ordered {
		doc.Keys = append(doc.Keys, JWK{
			Kty: "OKP",
			Use: "sig",
			Kid: k.KID,
			Alg: "EdDSA",
			Crv: "Ed25519",
			X:   base64.RawURLEncoding.EncodeToString(k.PublicKey),
		})
	}
	return doc
}

// JWKSJSON marshals the current JWKS document to JSON.
func (m *KeyManager) JWKSJSON() ([]byte, error) {
	return json.Marshal(m.JWKS())
}

func generateEd25519SigningKey(now time.Time) (SigningKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SigningKey{}, fmt.Errorf("auth: generate ed25519 key: %w", err)
	}
	kidBytes := make([]byte, 8)
	if _, err := rand.Read(kidBytes); err != nil {
		return SigningKey{}, fmt.Errorf("auth: generate kid: %w", err)
	}
	return SigningKey{
		KID:        "oxw-" + hex.EncodeToString(kidBytes),
		Algorithm:  "EdDSA",
		PublicKey:  pub,
		PrivateKey: priv,
		IsActive:   true,
		CreatedAt:  now.UTC(),
	}, nil
}

// MemorySigningKeyStore is an in-memory SigningKeyStore implementation for tests.
type MemorySigningKeyStore struct {
	mu   sync.RWMutex
	keys map[string]SigningKey
}

// NewMemorySigningKeyStore creates an empty MemorySigningKeyStore.
func NewMemorySigningKeyStore() *MemorySigningKeyStore {
	return &MemorySigningKeyStore{keys: make(map[string]SigningKey)}
}

func (s *MemorySigningKeyStore) ListSigningKeys(_ context.Context) ([]SigningKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SigningKey, 0, len(s.keys))
	for _, k := range s.keys {
		out = append(out, k)
	}
	return out, nil
}

func (s *MemorySigningKeyStore) SaveSigningKey(_ context.Context, key SigningKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[key.KID] = key
	return nil
}

func (s *MemorySigningKeyStore) DeactivateAllSigningKeys(_ context.Context, rotatedAt time.Time, expiresAt *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for kid, k := range s.keys {
		if k.IsActive {
			k.IsActive = false
			rot := rotatedAt
			k.RotatedAt = &rot
			if expiresAt != nil {
				exp := *expiresAt
				k.ExpiresAt = &exp
			}
			s.keys[kid] = k
		}
	}
	return nil
}

// PGSigningKeyStore persists signing keys in PostgreSQL signing_keys table.
type PGSigningKeyStore struct {
	pool *pgxpool.Pool
	seed string
}

// NewPGSigningKeyStore creates a PostgreSQL-backed SigningKeyStore.
// If signingKeySeed is non-empty, private keys are encrypted at rest with AES-256-GCM.
func NewPGSigningKeyStore(pool *pgxpool.Pool, signingKeySeed string) *PGSigningKeyStore {
	return &PGSigningKeyStore{pool: pool, seed: signingKeySeed}
}

func (s *PGSigningKeyStore) ListSigningKeys(ctx context.Context) ([]SigningKey, error) {
	const query = `
SELECT kid, algorithm, public_key, private_key_enc, is_active, created_at, rotated_at, expires_at
FROM signing_keys
ORDER BY is_active DESC, created_at DESC`

	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []SigningKey
	for rows.Next() {
		var (
			k       SigningKey
			pubRaw  []byte
			privEnc []byte
		)
		if err := rows.Scan(&k.KID, &k.Algorithm, &pubRaw, &privEnc, &k.IsActive, &k.CreatedAt, &k.RotatedAt, &k.ExpiresAt); err != nil {
			return nil, err
		}
		privRaw, err := decryptPrivateKey(s.seed, privEnc)
		if err != nil {
			return nil, fmt.Errorf("auth: decrypt signing key %s: %w", k.KID, err)
		}
		if len(pubRaw) != ed25519.PublicKeySize || len(privRaw) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("auth: invalid key lengths for %s", k.KID)
		}
		k.PublicKey = ed25519.PublicKey(pubRaw)
		k.PrivateKey = ed25519.PrivateKey(privRaw)
		result = append(result, k)
	}
	return result, rows.Err()
}

func (s *PGSigningKeyStore) SaveSigningKey(ctx context.Context, key SigningKey) error {
	privEnc, err := encryptPrivateKey(s.seed, key.PrivateKey)
	if err != nil {
		return err
	}
	const query = `
INSERT INTO signing_keys (kid, algorithm, public_key, private_key_enc, is_active, created_at, rotated_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (kid) DO UPDATE
SET is_active = EXCLUDED.is_active,
    rotated_at = EXCLUDED.rotated_at,
    expires_at = EXCLUDED.expires_at`

	_, err = s.pool.Exec(ctx, query,
		key.KID, key.Algorithm, []byte(key.PublicKey), privEnc,
		key.IsActive, key.CreatedAt, key.RotatedAt, key.ExpiresAt)
	return err
}

func (s *PGSigningKeyStore) DeactivateAllSigningKeys(ctx context.Context, rotatedAt time.Time, expiresAt *time.Time) error {
	const query = `
UPDATE signing_keys
SET is_active = FALSE,
    rotated_at = $1,
    expires_at = COALESCE($2, expires_at)
WHERE is_active = TRUE`

	_, err := s.pool.Exec(ctx, query, rotatedAt, expiresAt)
	return err
}

const (
	keyEncVersionRaw    byte = 0x00
	keyEncVersionAESGCM byte = 0x01
)

func encryptPrivateKey(seed string, priv []byte) ([]byte, error) {
	if seed == "" {
		out := make([]byte, 1+len(priv))
		out[0] = keyEncVersionRaw
		copy(out[1:], priv)
		return out, nil
	}
	key := sha256.Sum256([]byte(seed))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, priv, nil)
	out := make([]byte, 1+len(nonce)+len(ciphertext))
	out[0] = keyEncVersionAESGCM
	copy(out[1:], nonce)
	copy(out[1+len(nonce):], ciphertext)
	return out, nil
}

func decryptPrivateKey(seed string, enc []byte) ([]byte, error) {
	if len(enc) == 0 {
		return nil, errors.New("empty encrypted private key")
	}
	switch enc[0] {
	case keyEncVersionRaw:
		out := make([]byte, len(enc)-1)
		copy(out, enc[1:])
		return out, nil
	case keyEncVersionAESGCM:
		if seed == "" {
			return nil, errors.New("signing key seed required to decrypt signing key")
		}
		key := sha256.Sum256([]byte(seed))
		block, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		ns := gcm.NonceSize()
		if len(enc) < 1+ns {
			return nil, errors.New("truncated encrypted private key")
		}
		nonce := enc[1 : 1+ns]
		ciphertext := enc[1+ns:]
		return gcm.Open(nil, nonce, ciphertext, nil)
	default:
		// Backward compatibility: raw 64-byte Ed25519 key without version prefix.
		if len(enc) == ed25519.PrivateKeySize {
			out := make([]byte, len(enc))
			copy(out, enc)
			return out, nil
		}
		return nil, fmt.Errorf("unknown private key encoding version 0x%02x", enc[0])
	}
}
