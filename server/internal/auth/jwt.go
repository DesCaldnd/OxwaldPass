package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	DefaultAccessTokenTTL = 15 * time.Minute
	DefaultClockSkew      = 30 * time.Second
)

var (
	ErrInvalidToken     = errors.New("auth: invalid token")
	ErrTokenExpired     = errors.New("auth: token expired")
	ErrTokenNotYetValid = errors.New("auth: token not yet valid")
	ErrInvalidSignature = errors.New("auth: invalid signature")
	ErrInvalidIssuer    = errors.New("auth: invalid issuer")
)

// Claims represents the OxwaldPass JWT payload compatible with OxwaldApi/go/auth.
type Claims struct {
	Issuer    string            `json:"iss"`
	Subject   string            `json:"sub"`
	Email     string            `json:"email,omitempty"`
	Name      string            `json:"name,omitempty"`
	DeviceID  string            `json:"did,omitempty"`
	SessionID string            `json:"sid,omitempty"`
	Audience  string            `json:"aud,omitempty"`
	Azp       string            `json:"azp,omitempty"`
	AppTier   string            `json:"app_tier,omitempty"`
	Fam       string            `json:"fam,omitempty"`
	FamilyID  string            `json:"family_id,omitempty"`
	Teams     map[string]string `json:"teams,omitempty"`
	Scope     string            `json:"scope,omitempty"`
	Nonce     string            `json:"nonce,omitempty"`
	IssuedAt  int64             `json:"iat"`
	ExpiresAt int64             `json:"exp"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// JWTManager signs and verifies Ed25519 (EdDSA) JWTs.
type JWTManager struct {
	keys      *KeyManager
	issuer    string
	accessTTL time.Duration
	clockSkew time.Duration
	now       func() time.Time
}

// NewJWTManager constructs a JWTManager.
func NewJWTManager(keys *KeyManager, issuer string, accessTTL time.Duration) *JWTManager {
	if accessTTL <= 0 {
		accessTTL = DefaultAccessTokenTTL
	}
	return &JWTManager{
		keys:      keys,
		issuer:    strings.TrimRight(issuer, "/"),
		accessTTL: accessTTL,
		clockSkew: DefaultClockSkew,
		now:       time.Now,
	}
}

// SetClock overrides the clock used for signing and verification (primarily for tests).
func (m *JWTManager) SetClock(now func() time.Time) {
	if now != nil {
		m.now = now
	}
}

// SignAccessToken signs claims with the active Ed25519 key and returns a compact JWT string.
func (m *JWTManager) SignAccessToken(claims Claims) (string, error) {
	return m.SignTokenWithTTL(claims, m.accessTTL)
}

// SignTokenWithTTL signs claims with a custom lifetime.
func (m *JWTManager) SignTokenWithTTL(claims Claims, ttl time.Duration) (string, error) {
	if m.keys == nil {
		return "", ErrNoActiveSigningKey
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return "", fmt.Errorf("%w: missing sub", ErrInvalidToken)
	}
	key, err := m.keys.ActiveKey()
	if err != nil {
		return "", err
	}

	now := m.now()
	if claims.Issuer == "" {
		claims.Issuer = m.issuer
	}
	if claims.Azp == "" && claims.Audience != "" {
		claims.Azp = claims.Audience
	}
	// Keep fam and family_id synchronized so both compact readers and OxwaldApi/go/auth extract FamilyID.
	if claims.Fam != "" && claims.FamilyID == "" {
		claims.FamilyID = claims.Fam
	} else if claims.FamilyID != "" && claims.Fam == "" {
		claims.Fam = claims.FamilyID
	}
	if ttl <= 0 {
		ttl = m.accessTTL
	}
	claims.IssuedAt = now.Unix()
	claims.ExpiresAt = now.Add(ttl).Unix()

	hdrBytes, err := json.Marshal(jwtHeader{
		Alg: "EdDSA",
		Typ: "JWT",
		Kid: key.KID,
	})
	if err != nil {
		return "", fmt.Errorf("auth: marshal jwt header: %w", err)
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("auth: marshal jwt claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)

	sig := ed25519.Sign(key.PrivateKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyAccessToken validates rawToken's EdDSA signature, issuer, and timestamps, returning its Claims.
func (m *JWTManager) VerifyAccessToken(ctx context.Context, rawToken string) (*Claims, error) {
	if m.keys == nil {
		return nil, ErrNoActiveSigningKey
	}
	rawToken = strings.TrimSpace(rawToken)
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed jwt", ErrInvalidToken)
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid header encoding", ErrInvalidToken)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("%w: invalid header json", ErrInvalidToken)
	}
	if hdr.Alg != "EdDSA" {
		return nil, fmt.Errorf("%w: unsupported alg %q", ErrInvalidToken, hdr.Alg)
	}

	pubRaw, err := m.keys.GetKey(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	pub, ok := pubRaw.(ed25519.PublicKey)
	if !ok {
		return nil, ErrInvalidSignature
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrInvalidSignature
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(pub, signingInput, sigBytes) {
		return nil, ErrInvalidSignature
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid payload encoding", ErrInvalidToken)
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: invalid payload json", ErrInvalidToken)
	}

	now := m.now()
	if claims.ExpiresAt == 0 {
		return nil, fmt.Errorf("%w: missing exp", ErrInvalidToken)
	}
	if now.Add(-m.clockSkew).After(time.Unix(claims.ExpiresAt, 0)) {
		return nil, ErrTokenExpired
	}
	if claims.IssuedAt > 0 && now.Add(m.clockSkew).Before(time.Unix(claims.IssuedAt, 0)) {
		return nil, ErrTokenNotYetValid
	}
	if m.issuer != "" && claims.Issuer != m.issuer {
		return nil, fmt.Errorf("%w: got %q", ErrInvalidIssuer, claims.Issuer)
	}
	if claims.Subject == "" {
		return nil, fmt.Errorf("%w: missing sub", ErrInvalidToken)
	}

	if claims.Fam == "" && claims.FamilyID != "" {
		claims.Fam = claims.FamilyID
	} else if claims.FamilyID == "" && claims.Fam != "" {
		claims.FamilyID = claims.Fam
	}

	return &claims, nil
}
