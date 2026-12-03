package auth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const DefaultOfflinePassportTTL = 30 * 24 * time.Hour

var (
	ErrInvalidPassport = errors.New("auth: invalid offline passport")
	ErrPassportExpired = errors.New("auth: offline passport expired")
)

// PassportInput contains the identity data embedded in an OfflinePassport.
type PassportInput struct {
	UserID      string
	DeviceID    string
	Email       string
	DisplayName string
	FamilyID    string
	TeamIDs     []string
	AppTier     idv1.AppTier
	Scopes      []string
}

// PassportManager issues and verifies Ed25519-signed OfflinePassport certificates.
type PassportManager struct {
	keys *KeyManager
	ttl  time.Duration
	now  func() time.Time
}

// NewPassportManager constructs a PassportManager with the given TTL (default 30 days).
func NewPassportManager(keys *KeyManager, ttl time.Duration) *PassportManager {
	if ttl <= 0 {
		ttl = DefaultOfflinePassportTTL
	}
	return &PassportManager{
		keys: keys,
		ttl:  ttl,
		now:  time.Now,
	}
}

// SetClock overrides the clock used by PassportManager (primarily for tests).
func (m *PassportManager) SetClock(now func() time.Time) {
	if now != nil {
		m.now = now
	}
}

// Issue creates and signs an OfflinePassport for the given input.
func (m *PassportManager) Issue(in PassportInput) (*idv1.OfflinePassport, error) {
	if m.keys == nil {
		return nil, ErrNoActiveSigningKey
	}
	if in.UserID == "" || in.DeviceID == "" {
		return nil, fmt.Errorf("%w: user_id and device_id are required", ErrInvalidPassport)
	}
	key, err := m.keys.ActiveKey()
	if err != nil {
		return nil, err
	}

	now := m.now().UTC()
	exp := now.Add(m.ttl)

	unsigned := &idv1.OfflinePassport{
		PassportId:  db.NewUUIDv7().String(),
		UserId:      in.UserID,
		DeviceId:    in.DeviceID,
		Email:       in.Email,
		DisplayName: in.DisplayName,
		FamilyId:    in.FamilyID,
		TeamIds:     append([]string(nil), in.TeamIDs...),
		AppTier:     in.AppTier,
		Scopes:      append([]string(nil), in.Scopes...),
		IssuedAt:    timestamppb.New(now),
		ExpiresAt:   timestamppb.New(exp),
	}

	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(unsigned)
	if err != nil {
		return nil, fmt.Errorf("auth: marshal offline passport payload: %w", err)
	}

	sig := ed25519.Sign(key.PrivateKey, payload)

	unsigned.Payload = payload
	unsigned.ServerSignatureEd25519 = sig
	unsigned.SigningKeyId = key.KID
	return unsigned, nil
}

// Verify checks the Ed25519 signature, payload integrity, and expiration of passport.
func (m *PassportManager) Verify(ctx context.Context, passport *idv1.OfflinePassport) error {
	if m.keys == nil {
		return ErrNoActiveSigningKey
	}
	if passport == nil || len(passport.Payload) == 0 || len(passport.ServerSignatureEd25519) == 0 {
		return ErrInvalidPassport
	}

	pubRaw, err := m.keys.GetKey(ctx, passport.SigningKeyId)
	if err != nil {
		return err
	}
	pub, ok := pubRaw.(ed25519.PublicKey)
	if !ok {
		return ErrInvalidSignature
	}
	if !ed25519.Verify(pub, passport.Payload, passport.ServerSignatureEd25519) {
		return ErrInvalidSignature
	}

	var decoded idv1.OfflinePassport
	if err := proto.Unmarshal(passport.Payload, &decoded); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPassport, err)
	}
	if decoded.PassportId != passport.PassportId ||
		decoded.UserId != passport.UserId ||
		decoded.DeviceId != passport.DeviceId {
		return fmt.Errorf("%w: payload mismatch", ErrInvalidPassport)
	}
	if decoded.ExpiresAt == nil || !m.now().Before(decoded.ExpiresAt.AsTime()) {
		return ErrPassportExpired
	}
	return nil
}
