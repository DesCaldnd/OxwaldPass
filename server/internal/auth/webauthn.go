package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const defaultCeremonyTTL = 5 * time.Minute

var (
	ErrWebAuthnSessionNotFound   = errors.New("auth: webauthn ceremony session not found or expired")
	ErrWebAuthnCredentialMissing = errors.New("auth: webauthn credential not found")
	ErrWebAuthnSessionsBusy      = errors.New("auth: too many pending WebAuthn ceremonies")
)

// WebAuthnCredentialRecord mirrors the webauthn_credentials PostgreSQL table.
type WebAuthnCredentialRecord struct {
	ID             uuid.UUID
	UserID         uuid.UUID
	CredentialID   []byte
	PublicKey      []byte
	SignCount      uint32
	BackupEligible bool
	BackupState    bool
	Name           string
	CreatedAt      time.Time
	LastUsedAt     *time.Time
}

// ToWebAuthnCredential converts the persisted record to a go-webauthn Credential.
func (r WebAuthnCredentialRecord) ToWebAuthnCredential() webauthn.Credential {
	return webauthn.Credential{
		ID:        append([]byte(nil), r.CredentialID...),
		PublicKey: append([]byte(nil), r.PublicKey...),
		Flags: webauthn.CredentialFlags{
			UserVerified:   true,
			BackupEligible: r.BackupEligible,
			BackupState:    r.BackupState,
		},
		Authenticator: webauthn.Authenticator{
			SignCount: r.SignCount,
		},
	}
}

// WebAuthnUser adapts an OxwaldPass user to the webauthn.User interface.
type WebAuthnUser struct {
	ID          uuid.UUID
	Username    string
	DisplayName string
	Credentials []WebAuthnCredentialRecord
}

func (u *WebAuthnUser) WebAuthnID() []byte {
	b := u.ID[:]
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func (u *WebAuthnUser) WebAuthnName() string {
	return u.Username
}

func (u *WebAuthnUser) WebAuthnDisplayName() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Username
}

func (u *WebAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(u.Credentials))
	for _, c := range u.Credentials {
		out = append(out, c.ToWebAuthnCredential())
	}
	return out
}

// WebAuthnStore persists passkeys in webauthn_credentials.
type WebAuthnStore interface {
	ListCredentialsByUser(ctx context.Context, userID uuid.UUID) ([]WebAuthnCredentialRecord, error)
	SaveCredential(ctx context.Context, rec WebAuthnCredentialRecord) error
	UpdateCredentialSignCount(ctx context.Context, credentialID []byte, signCount uint32, lastUsedAt time.Time) error
	DeleteCredential(ctx context.Context, userID, id uuid.UUID) error
}

type ceremonyEntry struct {
	data      *webauthn.SessionData
	expiresAt time.Time
}

// WebAuthnManager wraps github.com/go-webauthn/webauthn/webauthn with ceremony session state and persistence.
type WebAuthnManager struct {
	wa    *webauthn.WebAuthn
	store WebAuthnStore
	now   func() time.Time
	ttl   time.Duration

	mu       sync.Mutex
	sessions map[string]ceremonyEntry
}

// NewWebAuthnManager initializes a WebAuthnManager for the given Relying Party configuration.
func NewWebAuthnManager(rpID, rpDisplayName string, rpOrigins []string, store WebAuthnStore) (*WebAuthnManager, error) {
	if store == nil {
		store = NewMemoryWebAuthnStore()
	}
	cfg := &webauthn.Config{RPID: rpID, RPDisplayName: rpDisplayName}
	for _, origin := range rpOrigins {
		if strings.HasPrefix(origin, "android:apk-key-hash:") {
			cfg.RPOpaqueOrigins = append(cfg.RPOpaqueOrigins, origin)
		} else {
			cfg.RPOrigins = append(cfg.RPOrigins, origin)
		}
	}
	wa, err := webauthn.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("auth: init webauthn: %w", err)
	}
	return &WebAuthnManager{
		wa:       wa,
		store:    store,
		now:      time.Now,
		ttl:      defaultCeremonyTTL,
		sessions: make(map[string]ceremonyEntry),
	}, nil
}

// BeginRegistration starts a passkey registration ceremony and returns a ceremony sessionID + creation options.
func (m *WebAuthnManager) BeginRegistration(ctx context.Context, user *WebAuthnUser) (string, *protocol.CredentialCreation, error) {
	if user == nil {
		return "", nil, errors.New("auth: user is required")
	}
	creds, err := m.store.ListCredentialsByUser(ctx, user.ID)
	if err != nil {
		return "", nil, err
	}
	user.Credentials = creds

	excluded := make([]protocol.CredentialDescriptor, 0, len(creds))
	for _, cred := range user.WebAuthnCredentials() {
		excluded = append(excluded, cred.Descriptor())
	}
	creation, session, err := m.wa.BeginRegistration(user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
		}),
		webauthn.WithExclusions(excluded),
	)
	if err != nil {
		return "", nil, fmt.Errorf("auth: begin webauthn registration: %w", err)
	}

	sessionID, err := RandomToken(24)
	if err != nil {
		return "", nil, err
	}
	if err := m.putSession(sessionID, session); err != nil {
		return "", nil, err
	}
	return sessionID, creation, nil
}

// FinishRegistration completes a passkey registration ceremony and saves the credential.
func (m *WebAuthnManager) FinishRegistration(ctx context.Context, user *WebAuthnUser, sessionID, name string, r *http.Request) (*WebAuthnCredentialRecord, error) {
	session, ok := m.takeSession(sessionID)
	if !ok {
		return nil, ErrWebAuthnSessionNotFound
	}
	creds, err := m.store.ListCredentialsByUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	user.Credentials = creds

	cred, err := m.wa.FinishRegistration(user, *session, r)
	if err != nil {
		return nil, fmt.Errorf("auth: finish webauthn registration: %w", err)
	}

	rec := WebAuthnCredentialRecord{
		ID:             db.NewUUIDv7(),
		UserID:         user.ID,
		CredentialID:   append([]byte(nil), cred.ID...),
		PublicKey:      append([]byte(nil), cred.PublicKey...),
		SignCount:      cred.Authenticator.SignCount,
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
		Name:           name,
		CreatedAt:      m.now().UTC(),
	}
	if err := m.store.SaveCredential(ctx, rec); err != nil {
		return nil, fmt.Errorf("auth: save webauthn credential: %w", err)
	}
	return &rec, nil
}

// BeginLogin starts a passkey authentication ceremony and returns a ceremony sessionID + assertion options.
func (m *WebAuthnManager) BeginLogin(ctx context.Context, user *WebAuthnUser) (string, *protocol.CredentialAssertion, error) {
	if user == nil {
		return "", nil, errors.New("auth: user is required")
	}
	creds, err := m.store.ListCredentialsByUser(ctx, user.ID)
	if err != nil {
		return "", nil, err
	}
	if len(creds) == 0 {
		return "", nil, ErrWebAuthnCredentialMissing
	}
	user.Credentials = creds

	assertion, session, err := m.wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return "", nil, fmt.Errorf("auth: begin webauthn login: %w", err)
	}

	sessionID, err := RandomToken(24)
	if err != nil {
		return "", nil, err
	}
	if err := m.putSession(sessionID, session); err != nil {
		return "", nil, err
	}
	return sessionID, assertion, nil
}

// FinishLogin validates a passkey login assertion and updates the credential's sign_count and last_used_at.
func (m *WebAuthnManager) FinishLogin(ctx context.Context, user *WebAuthnUser, sessionID string, r *http.Request) (*webauthn.Credential, error) {
	session, ok := m.takeSession(sessionID)
	if !ok {
		return nil, ErrWebAuthnSessionNotFound
	}
	creds, err := m.store.ListCredentialsByUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	user.Credentials = creds

	cred, err := m.wa.FinishLogin(user, *session, r)
	if err != nil {
		return nil, fmt.Errorf("auth: finish webauthn login: %w", err)
	}
	if cred.Authenticator.CloneWarning {
		return nil, errors.New("auth: WebAuthn authenticator counter did not increase")
	}
	if err := m.store.UpdateCredentialSignCount(ctx, cred.ID, cred.Authenticator.SignCount, m.now().UTC()); err != nil {
		return nil, fmt.Errorf("auth: update webauthn sign_count: %w", err)
	}
	return cred, nil
}

// ListCredentials returns all registered passkeys for userID.
func (m *WebAuthnManager) ListCredentials(ctx context.Context, userID uuid.UUID) ([]WebAuthnCredentialRecord, error) {
	return m.store.ListCredentialsByUser(ctx, userID)
}

// DeleteCredential removes a registered passkey owned by userID.
func (m *WebAuthnManager) DeleteCredential(ctx context.Context, userID, credRecordID uuid.UUID) error {
	return m.store.DeleteCredential(ctx, userID, credRecordID)
}

func (m *WebAuthnManager) putSession(id string, data *webauthn.SessionData) error {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.sessions {
		if !now.Before(v.expiresAt) {
			delete(m.sessions, k)
		}
	}
	if len(m.sessions) >= 4096 {
		return ErrWebAuthnSessionsBusy
	}
	m.sessions[id] = ceremonyEntry{data: data, expiresAt: now.Add(m.ttl)}
	return nil
}

func (m *WebAuthnManager) takeSession(id string) (*webauthn.SessionData, bool) {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.sessions[id]
	if !ok {
		return nil, false
	}
	delete(m.sessions, id)
	if !now.Before(entry.expiresAt) {
		return nil, false
	}
	return entry.data, true
}

// MemoryWebAuthnStore is an in-memory WebAuthnStore for unit tests.
type MemoryWebAuthnStore struct {
	mu    sync.RWMutex
	creds map[uuid.UUID]WebAuthnCredentialRecord
}

func NewMemoryWebAuthnStore() *MemoryWebAuthnStore {
	return &MemoryWebAuthnStore{creds: make(map[uuid.UUID]WebAuthnCredentialRecord)}
}

func (s *MemoryWebAuthnStore) ListCredentialsByUser(_ context.Context, userID uuid.UUID) ([]WebAuthnCredentialRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []WebAuthnCredentialRecord
	for _, c := range s.creds {
		if c.UserID == userID {
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *MemoryWebAuthnStore) SaveCredential(_ context.Context, rec WebAuthnCredentialRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creds[rec.ID] = rec
	return nil
}

func (s *MemoryWebAuthnStore) UpdateCredentialSignCount(_ context.Context, credentialID []byte, signCount uint32, lastUsedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, c := range s.creds {
		if string(c.CredentialID) == string(credentialID) {
			c.SignCount = signCount
			t := lastUsedAt
			c.LastUsedAt = &t
			s.creds[id] = c
			return nil
		}
	}
	return ErrWebAuthnCredentialMissing
}

func (s *MemoryWebAuthnStore) DeleteCredential(_ context.Context, userID, id uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.creds[id]
	if !ok || c.UserID != userID {
		return ErrWebAuthnCredentialMissing
	}
	delete(s.creds, id)
	return nil
}

// PGWebAuthnStore persists passkeys in PostgreSQL webauthn_credentials table.
type PGWebAuthnStore struct {
	queries webAuthnQueries
}

type webAuthnQueries interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func NewPGWebAuthnStore(queries webAuthnQueries) *PGWebAuthnStore {
	return &PGWebAuthnStore{queries: queries}
}

func (s *PGWebAuthnStore) ListCredentialsByUser(ctx context.Context, userID uuid.UUID) ([]WebAuthnCredentialRecord, error) {
	const query = `
SELECT id, user_id, credential_id, public_key, sign_count, name, created_at, last_used_at, backup_eligible, backup_state
FROM webauthn_credentials
WHERE user_id = $1
ORDER BY created_at DESC`

	rows, err := s.queries.Query(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []WebAuthnCredentialRecord
	for rows.Next() {
		var (
			r         WebAuthnCredentialRecord
			signCount int64
		)
		if err := rows.Scan(&r.ID, &r.UserID, &r.CredentialID, &r.PublicKey, &signCount, &r.Name, &r.CreatedAt, &r.LastUsedAt, &r.BackupEligible, &r.BackupState); err != nil {
			return nil, err
		}
		r.SignCount = uint32(signCount)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *PGWebAuthnStore) SaveCredential(ctx context.Context, rec WebAuthnCredentialRecord) error {
	const query = `
INSERT INTO webauthn_credentials (id, user_id, credential_id, public_key, sign_count, name, created_at, last_used_at, backup_eligible, backup_state)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
	_, err := s.queries.Exec(ctx, query,
		rec.ID, rec.UserID, rec.CredentialID, rec.PublicKey,
		int64(rec.SignCount), rec.Name, rec.CreatedAt, rec.LastUsedAt, rec.BackupEligible, rec.BackupState)
	return err
}

func (s *PGWebAuthnStore) UpdateCredentialSignCount(ctx context.Context, credentialID []byte, signCount uint32, lastUsedAt time.Time) error {
	const query = `
UPDATE webauthn_credentials
SET sign_count = $2,
    last_used_at = $3
WHERE credential_id = $1 AND ($2 > sign_count OR ($2 = 0 AND sign_count = 0))`
	tag, err := s.queries.Exec(ctx, query, credentialID, int64(signCount), lastUsedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrWebAuthnCredentialMissing
	}
	return nil
}

func (s *PGWebAuthnStore) DeleteCredential(ctx context.Context, userID, id uuid.UUID) error {
	const query = `DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2`
	tag, err := s.queries.Exec(ctx, query, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}
