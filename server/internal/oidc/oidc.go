package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/db"
	"github.com/google/uuid"
)

const (
	TierEcosystem = "ECOSYSTEM"
	TierExternal  = "EXTERNAL"

	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"

	DeviceStatusPending  = "PENDING"
	DeviceStatusApproved = "APPROVED"
	DeviceStatusDenied   = "DENIED"
	DeviceStatusExpired  = "EXPIRED"
	DeviceStatusConsumed = "CONSUMED"

	DefaultAuthCodeTTL       = 5 * time.Minute
	DefaultDeviceCodeTTL     = 10 * time.Minute
	DefaultDeviceIntervalSec = 5
	DefaultSessionSliding    = 180 * 24 * time.Hour
	DefaultAccessTokenTTL    = 15 * time.Minute

	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
)

var (
	ErrInvalidScope         = errors.New("invalid_scope")
	ErrInvalidRequest       = errors.New("invalid_request")
	ErrInvalidClient        = errors.New("invalid_client")
	ErrInvalidGrant         = errors.New("invalid_grant")
	ErrUnsupportedGrantType = errors.New("unsupported_grant_type")
	ErrAuthorizationPending = errors.New("authorization_pending")
	ErrSlowDown             = errors.New("slow_down")
	ErrAccessDenied         = errors.New("access_denied")
	ErrExpiredToken         = errors.New("expired_token")
	ErrNotFound             = errors.New("oidc: not found")
)

var externalAllowedScopes = map[string]struct{}{
	"openid":  {},
	"profile": {},
	"email":   {},
}

var ecosystemAllowedScopes = map[string]struct{}{
	"openid":         {},
	"profile":        {},
	"email":          {},
	"offline_access": {},
	"pulse:write":    {},
	"pulse:read":     {},
	"devices:read":   {},
	"devices:write":  {},
	"vault:read":     {},
	"vault:write":    {},
	"groups:read":    {},
	"groups:write":   {},
	"notify:send":    {},
	"actions:invoke": {},
}

var ecosystemScopePrefixes = []string{
	"pulse:",
	"devices:",
	"vault:",
	"groups:",
	"notify:",
	"actions:",
}

// ValidateScopesForTier enforces that EXTERNAL apps can ONLY request openid, profile, and email.
// Any ecosystem scope (pulse:*, devices:*, vault:*, groups:*, notify:*, actions:*) or unknown scope
// requested by an EXTERNAL app is rejected with ErrInvalidScope.
func ValidateScopesForTier(tier string, scopes []string) error {
	normalizedTier := strings.ToUpper(strings.TrimSpace(tier))
	if normalizedTier != TierEcosystem && normalizedTier != TierExternal {
		return fmt.Errorf("%w: unknown app tier %q", ErrInvalidScope, tier)
	}
	for _, raw := range scopes {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if normalizedTier == TierExternal {
			if _, ok := externalAllowedScopes[s]; !ok {
				return fmt.Errorf("%w: scope %q is not permitted for EXTERNAL apps", ErrInvalidScope, s)
			}
			continue
		}
		// ECOSYSTEM tier: allow known scopes or valid ecosystem namespace scopes.
		if _, ok := ecosystemAllowedScopes[s]; ok {
			continue
		}
		if hasEcosystemPrefix(s) {
			continue
		}
		return fmt.Errorf("%w: unknown scope %q", ErrInvalidScope, s)
	}
	return nil
}

func hasEcosystemPrefix(scope string) bool {
	for _, p := range ecosystemScopePrefixes {
		if strings.HasPrefix(scope, p) && len(scope) > len(p) {
			return true
		}
	}
	return false
}

// VerifyPKCE validates an OAuth 2.1 PKCE S256 code_verifier against code_challenge.
func VerifyPKCE(codeVerifier, codeChallenge, method string) error {
	if method != "S256" {
		return fmt.Errorf("%w: only S256 code_challenge_method is supported", ErrInvalidGrant)
	}
	if len(codeVerifier) < 43 || len(codeVerifier) > 128 {
		return fmt.Errorf("%w: invalid code_verifier length", ErrInvalidGrant)
	}
	if codeChallenge == "" {
		return fmt.Errorf("%w: missing code_challenge", ErrInvalidGrant)
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	expected := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(expected), []byte(codeChallenge)) != 1 {
		return fmt.Errorf("%w: pkce verification failed", ErrInvalidGrant)
	}
	return nil
}

// App represents a registered OAuth 2.1 / OIDC client from the apps table.
type App struct {
	AppID            string
	Tier             string
	ClientSecretHash string
	RedirectURIs     []string
	AllowedScopes    []string
}

// UserClaimsInfo holds user identity and group membership used to mint JWTs and serve /userinfo.
type UserClaimsInfo struct {
	UserID          uuid.UUID
	Username        string
	DisplayName     string
	Email           string
	EmailVerifiedAt *time.Time
	AvatarURL       string
	DisabledAt      *time.Time
	FamilyID        string
	Teams           map[string]string
}

// AuthCodeRecord represents a row in oauth_codes.
type AuthCodeRecord struct {
	CodeHash            string
	AppID               string
	UserID              uuid.UUID
	DeviceID            *uuid.UUID
	RedirectURI         string
	Scopes              []string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	ExpiresAt           time.Time
	ConsumedAt          *time.Time
	CreatedAt           time.Time
}

// DeviceCodeRecord represents a row in device_codes.
type DeviceCodeRecord struct {
	DeviceCodeHash string
	UserCode       string
	AppID          string
	Scopes         []string
	UserID         *uuid.UUID
	DeviceID       *uuid.UUID
	Status         string
	IntervalSec    int
	LastPolledAt   *time.Time
	ExpiresAt      time.Time
	CreatedAt      time.Time
}

// SessionRecord represents a row in sessions.
type SessionRecord struct {
	ID               uuid.UUID
	UserID           uuid.UUID
	DeviceID         *uuid.UUID
	AppID            string
	RefreshTokenHash string
	Scopes           []string
	IP               string
	UserAgent        string
	SlidingExpiresAt time.Time
	RevokedAt        *time.Time
	CreatedAt        time.Time
	LastRefreshedAt  time.Time
}

// Store abstracts persistence for OIDC/OAuth 2.1 flows.
type Store interface {
	GetApp(ctx context.Context, appID string) (App, error)
	GetUserClaimsInfo(ctx context.Context, userID uuid.UUID) (UserClaimsInfo, error)

	CreateAuthCode(ctx context.Context, rec AuthCodeRecord) error
	ConsumeAuthCode(ctx context.Context, codeHash string, now time.Time) (AuthCodeRecord, error)

	CreateSession(ctx context.Context, rec SessionRecord) error
	GetSessionByRefreshHash(ctx context.Context, refreshHash string) (SessionRecord, error)
	RotateSessionRefreshToken(ctx context.Context, sessionID uuid.UUID, oldHash, newHash string, newSlidingExp, now time.Time) error
	RevokeSessionByRefreshHash(ctx context.Context, refreshHash string, now time.Time) (SessionRecord, bool, error)

	CreateDeviceCode(ctx context.Context, rec DeviceCodeRecord) error
	GetDeviceCodeByHash(ctx context.Context, hash string) (DeviceCodeRecord, error)
	GetDeviceCodeByUserCode(ctx context.Context, userCode string) (DeviceCodeRecord, error)
	UpdateDeviceCodePoll(ctx context.Context, hash string, polledAt time.Time) error
	ApproveDeviceCode(ctx context.Context, userCode string, userID uuid.UUID, deviceID *uuid.UUID) error
	DenyDeviceCode(ctx context.Context, userCode string) error
	ConsumeDeviceCode(ctx context.Context, hash string) error
}

// Config configures the OIDC Provider.
type Config struct {
	IssuerURL            string
	ReleaseRevision      string
	AccessTokenTTL       time.Duration
	SessionSlidingWindow time.Duration
	AuthCodeTTL          time.Duration
	DeviceCodeTTL        time.Duration
	DevicePollInterval   int
}

// Provider implements OIDC / OAuth 2.1 endpoints and flows.
type Provider struct {
	cfg         Config
	store       Store
	keys        *auth.KeyManager
	jwt         *auth.JWTManager
	revocations *auth.RevocationHub
	now         func() time.Time
}

// NewProvider creates an OIDC Provider.
func NewProvider(cfg Config, store Store, keys *auth.KeyManager, jwtMgr *auth.JWTManager, revocations *auth.RevocationHub) *Provider {
	if cfg.IssuerURL == "" {
		cfg.IssuerURL = "https://oxwald.ru/pass"
	}
	cfg.IssuerURL = strings.TrimRight(cfg.IssuerURL, "/")
	if cfg.AccessTokenTTL <= 0 {
		cfg.AccessTokenTTL = DefaultAccessTokenTTL
	}
	if cfg.SessionSlidingWindow <= 0 {
		cfg.SessionSlidingWindow = DefaultSessionSliding
	}
	if cfg.AuthCodeTTL <= 0 {
		cfg.AuthCodeTTL = DefaultAuthCodeTTL
	}
	if cfg.DeviceCodeTTL <= 0 {
		cfg.DeviceCodeTTL = DefaultDeviceCodeTTL
	}
	if cfg.DevicePollInterval <= 0 {
		cfg.DevicePollInterval = DefaultDeviceIntervalSec
	}
	if store == nil {
		store = NewMemoryStore()
	}
	return &Provider{
		cfg:         cfg,
		store:       store,
		keys:        keys,
		jwt:         jwtMgr,
		revocations: revocations,
		now:         time.Now,
	}
}

// SetClock overrides the clock used by Provider (primarily for tests).
func (p *Provider) SetClock(now func() time.Time) {
	if now != nil {
		p.now = now
	}
}

// RegisterRoutes mounts all OIDC/OAuth 2.1 HTTP endpoints under prefix (e.g. "/pass" or "").
func (p *Provider) RegisterRoutes(mux *http.ServeMux, prefix string) {
	prefix = strings.TrimRight(prefix, "/")
	mux.HandleFunc("GET "+prefix+"/.well-known/openid-configuration", p.handleDiscovery)
	mux.HandleFunc("GET "+prefix+"/.well-known/jwks.json", p.handleJWKS)
	mux.HandleFunc("POST "+prefix+"/token", p.handleToken)
	mux.HandleFunc("POST "+prefix+"/device/authorize", p.handleDeviceAuthorize)
	mux.HandleFunc("POST "+prefix+"/revoke", p.handleRevoke)
	mux.HandleFunc("GET "+prefix+"/userinfo", p.handleUserInfo)
}

// Handler returns an http.Handler with all OIDC endpoints mounted under prefix (e.g. "/pass").
func (p *Provider) Handler(prefix string) http.Handler {
	mux := http.NewServeMux()
	p.RegisterRoutes(mux, prefix)
	return mux
}

// AuthorizeInput describes a user-approved authorization request to issue an authorization code.
type AuthorizeInput struct {
	ClientID            string
	UserID              uuid.UUID
	DeviceID            *uuid.UUID
	RedirectURI         string
	Scopes              []string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
}

// IssueAuthorizationCode validates the client, redirect URI, scopes for tier, and PKCE challenge,
// then stores and returns a single-use authorization code.
func (p *Provider) IssueAuthorizationCode(ctx context.Context, in AuthorizeInput) (string, error) {
	if in.ClientID == "" || in.UserID == uuid.Nil || in.RedirectURI == "" {
		return "", fmt.Errorf("%w: client_id, user_id, and redirect_uri are required", ErrInvalidRequest)
	}
	if in.CodeChallenge == "" || in.CodeChallengeMethod != "S256" {
		return "", fmt.Errorf("%w: PKCE S256 code_challenge is required", ErrInvalidRequest)
	}

	app, err := p.store.GetApp(ctx, in.ClientID)
	if err != nil {
		return "", ErrInvalidClient
	}
	if !slices.Contains(app.RedirectURIs, in.RedirectURI) {
		return "", fmt.Errorf("%w: redirect_uri not registered", ErrInvalidRequest)
	}
	if err := validateAppScopes(app, in.Scopes); err != nil {
		return "", err
	}

	rawCode, err := auth.RandomToken(32)
	if err != nil {
		return "", err
	}

	now := p.now().UTC()
	rec := AuthCodeRecord{
		CodeHash:            auth.HashToken(rawCode),
		AppID:               app.AppID,
		UserID:              in.UserID,
		DeviceID:            in.DeviceID,
		RedirectURI:         in.RedirectURI,
		Scopes:              append([]string(nil), in.Scopes...),
		CodeChallenge:       in.CodeChallenge,
		CodeChallengeMethod: "S256",
		Nonce:               in.Nonce,
		ExpiresAt:           now.Add(p.cfg.AuthCodeTTL),
		CreatedAt:           now,
	}
	if err := p.store.CreateAuthCode(ctx, rec); err != nil {
		return "", err
	}
	return rawCode, nil
}

// ApproveDeviceCode approves a pending RFC 8628 device authorization by user_code.
func (p *Provider) ApproveDeviceCode(ctx context.Context, userCode string, userID uuid.UUID, deviceID *uuid.UUID) error {
	normalized := normalizeUserCode(userCode)
	rec, err := p.store.GetDeviceCodeByUserCode(ctx, normalized)
	if err != nil {
		return ErrNotFound
	}
	if !p.now().Before(rec.ExpiresAt) {
		return ErrExpiredToken
	}
	if rec.Status != DeviceStatusPending {
		return ErrInvalidGrant
	}
	return p.store.ApproveDeviceCode(ctx, normalized, userID, deviceID)
}

// DenyDeviceCode denies a pending RFC 8628 device authorization by user_code.
func (p *Provider) DenyDeviceCode(ctx context.Context, userCode string) error {
	normalized := normalizeUserCode(userCode)
	return p.store.DenyDeviceCode(ctx, normalized)
}

type discoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	JWKSURI                           string   `json:"jwks_uri"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	DeviceAuthorizationEndpoint       string   `json:"device_authorization_endpoint"`
	RevocationEndpoint                string   `json:"revocation_endpoint"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
}

// ReleaseRevisionHeader identifies the server build serving public discovery.
const ReleaseRevisionHeader = "X-OxwaldPass-Revision"

func (p *Provider) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	iss := p.cfg.IssuerURL
	doc := discoveryDocument{
		Issuer:                            iss,
		JWKSURI:                           iss + "/.well-known/jwks.json",
		AuthorizationEndpoint:             iss + "/authorize",
		TokenEndpoint:                     iss + "/token",
		DeviceAuthorizationEndpoint:       iss + "/device/authorize",
		RevocationEndpoint:                iss + "/revoke",
		UserInfoEndpoint:                  iss + "/userinfo",
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{GrantAuthorizationCode, GrantRefreshToken, GrantDeviceCode},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"EdDSA"},
		TokenEndpointAuthMethodsSupported: []string{"none", "client_secret_post", "client_secret_basic"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		ScopesSupported: []string{
			"openid", "profile", "email", "offline_access",
			"pulse:write", "pulse:read",
			"devices:read", "devices:write",
			"vault:read", "vault:write",
			"groups:read", "groups:write",
			"notify:send", "actions:invoke",
		},
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	if r.Method == http.MethodGet && p.cfg.ReleaseRevision != "" {
		w.Header().Set(ReleaseRevisionHeader, p.cfg.ReleaseRevision)
	}
	writeJSON(w, http.StatusOK, doc)
}

func (p *Provider) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	if p.keys == nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "signing keys unavailable")
		return
	}
	raw, err := p.keys.JWKSJSON()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to serialize jwks")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

func (p *Provider) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}

	grantType := r.FormValue("grant_type")
	switch grantType {
	case GrantAuthorizationCode:
		p.handleAuthCodeGrant(w, r)
	case GrantRefreshToken:
		p.handleRefreshTokenGrant(w, r)
	case GrantDeviceCode:
		p.handleDeviceCodeGrant(w, r)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
	}
}

func (p *Provider) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	code := strings.TrimSpace(r.FormValue("code"))
	redirectURI := strings.TrimSpace(r.FormValue("redirect_uri"))
	codeVerifier := strings.TrimSpace(r.FormValue("code_verifier"))
	clientID, clientSecret := extractClientCredentials(r)

	if code == "" || clientID == "" || redirectURI == "" || codeVerifier == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code, client_id, redirect_uri, and code_verifier are required")
		return
	}

	app, err := p.authenticateClient(ctx, clientID, clientSecret)
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}

	rec, err := p.store.ConsumeAuthCode(ctx, auth.HashToken(code), p.now().UTC())
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
		return
	}
	if rec.AppID != app.AppID || rec.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id or redirect_uri mismatch")
		return
	}
	if err := VerifyPKCE(codeVerifier, rec.CodeChallenge, rec.CodeChallengeMethod); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}

	resp, err := p.issueTokensForNewSession(ctx, app, rec.UserID, rec.DeviceID, rec.Scopes, rec.Nonce, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (p *Provider) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	refreshToken := strings.TrimSpace(r.FormValue("refresh_token"))
	clientID, clientSecret := extractClientCredentials(r)

	if refreshToken == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	oldHash := auth.HashToken(refreshToken)
	sess, err := p.store.GetSessionByRefreshHash(ctx, oldHash)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh token")
		return
	}
	now := p.now().UTC()
	if sess.RevokedAt != nil || !now.Before(sess.SlidingExpiresAt) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "session expired or revoked")
		return
	}
	if clientID != "" && clientID != sess.AppID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}
	app, err := p.authenticateClient(ctx, sess.AppID, clientSecret)
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}

	userInfo, err := p.store.GetUserClaimsInfo(ctx, sess.UserID)
	if err != nil || userInfo.DisabledAt != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user account unavailable")
		return
	}

	newRefresh, err := auth.RandomToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate refresh token")
		return
	}
	newHash := auth.HashToken(newRefresh)
	newSlidingExp := now.Add(p.cfg.SessionSlidingWindow)

	if err := p.store.RotateSessionRefreshToken(ctx, sess.ID, oldHash, newHash, newSlidingExp, now); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token rotation failed")
		return
	}

	var deviceIDStr string
	if sess.DeviceID != nil {
		deviceIDStr = sess.DeviceID.String()
	}
	accessToken, idToken, err := p.mintJWTs(app, userInfo, sess.ID.String(), deviceIDStr, sess.Scopes, "")
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to sign token")
		return
	}

	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(p.cfg.AccessTokenTTL.Seconds()),
		RefreshToken: newRefresh,
		IDToken:      idToken,
		Scope:        strings.Join(sess.Scopes, " "),
	})
}

type deviceAuthorizeResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int    `json:"interval"`
}

func (p *Provider) handleDeviceAuthorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	clientID, clientSecret := extractClientCredentials(r)
	if clientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id is required")
		return
	}

	app, err := p.authenticateClient(r.Context(), clientID, clientSecret)
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}

	scopes := strings.Fields(r.FormValue("scope"))
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}
	if err := validateAppScopes(app, scopes); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	}

	deviceCode, err := auth.RandomToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate device_code")
		return
	}
	userCode, err := generateUserCode()
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate user_code")
		return
	}

	now := p.now().UTC()
	rec := DeviceCodeRecord{
		DeviceCodeHash: auth.HashToken(deviceCode),
		UserCode:       userCode,
		AppID:          app.AppID,
		Scopes:         scopes,
		Status:         DeviceStatusPending,
		IntervalSec:    p.cfg.DevicePollInterval,
		ExpiresAt:      now.Add(p.cfg.DeviceCodeTTL),
		CreatedAt:      now,
	}
	if err := p.store.CreateDeviceCode(r.Context(), rec); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to persist device code")
		return
	}

	verifyURI := p.cfg.IssuerURL + "/device"
	writeJSON(w, http.StatusOK, deviceAuthorizeResponse{
		DeviceCode:              deviceCode,
		UserCode:                userCode,
		VerificationURI:         verifyURI,
		VerificationURIComplete: verifyURI + "?user_code=" + url.QueryEscape(userCode),
		ExpiresIn:               int64(p.cfg.DeviceCodeTTL.Seconds()),
		Interval:                p.cfg.DevicePollInterval,
	})
}

func (p *Provider) handleDeviceCodeGrant(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	deviceCode := strings.TrimSpace(r.FormValue("device_code"))
	clientID, clientSecret := extractClientCredentials(r)
	if deviceCode == "" || clientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "device_code and client_id are required")
		return
	}

	app, err := p.authenticateClient(ctx, clientID, clientSecret)
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}

	hash := auth.HashToken(deviceCode)
	rec, err := p.store.GetDeviceCodeByHash(ctx, hash)
	if err != nil || rec.AppID != app.AppID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "unknown device_code")
		return
	}

	now := p.now().UTC()
	if !now.Before(rec.ExpiresAt) || rec.Status == DeviceStatusExpired {
		writeOAuthError(w, http.StatusBadRequest, "expired_token", "device code expired")
		return
	}
	if rec.Status == DeviceStatusDenied {
		writeOAuthError(w, http.StatusBadRequest, "access_denied", "user denied authorization")
		return
	}
	if rec.Status == DeviceStatusConsumed {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "device code already consumed")
		return
	}
	if rec.Status == DeviceStatusPending {
		if rec.LastPolledAt != nil && now.Sub(*rec.LastPolledAt) < time.Duration(rec.IntervalSec)*time.Second {
			_ = p.store.UpdateDeviceCodePoll(ctx, hash, now)
			writeOAuthError(w, http.StatusBadRequest, "slow_down", "polling too frequently")
			return
		}
		_ = p.store.UpdateDeviceCodePoll(ctx, hash, now)
		writeOAuthError(w, http.StatusBadRequest, "authorization_pending", "authorization pending")
		return
	}

	if rec.UserID == nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "approved device code missing user")
		return
	}
	if err := p.store.ConsumeDeviceCode(ctx, hash); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "device code already consumed")
		return
	}

	resp, err := p.issueTokensForNewSession(ctx, app, *rec.UserID, rec.DeviceID, rec.Scopes, "", r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (p *Provider) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	token := strings.TrimSpace(r.FormValue("token"))
	if token == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}

	sess, revoked, err := p.store.RevokeSessionByRefreshHash(r.Context(), auth.HashToken(token), p.now().UTC())
	if err == nil && revoked && p.revocations != nil {
		p.revocations.RevokeSession(sess.UserID.String(), sess.ID.String(), "oauth_revoke")
	}

	// RFC 7009: revocation endpoint always returns 200 OK even for unknown tokens.
	w.WriteHeader(http.StatusOK)
}

type userInfoResponse struct {
	Sub               string `json:"sub"`
	Email             string `json:"email,omitempty"`
	EmailVerified     bool   `json:"email_verified,omitempty"`
	Name              string `json:"name,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Picture           string `json:"picture,omitempty"`
}

func (p *Provider) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	if p.jwt == nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "jwt manager unavailable")
		return
	}
	rawToken, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "missing bearer token")
		return
	}

	claims, err := p.jwt.VerifyAccessToken(r.Context(), rawToken)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "invalid or expired token")
		return
	}

	scopes := strings.Fields(claims.Scope)
	if !slices.Contains(scopes, "openid") {
		writeOAuthError(w, http.StatusForbidden, "insufficient_scope", "openid scope required")
		return
	}

	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "invalid subject")
		return
	}
	info, err := p.store.GetUserClaimsInfo(r.Context(), userID)
	if err != nil || info.DisabledAt != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "user unavailable")
		return
	}

	resp := userInfoResponse{Sub: info.UserID.String()}
	if slices.Contains(scopes, "email") {
		resp.Email = info.Email
		resp.EmailVerified = info.EmailVerifiedAt != nil
	}
	if slices.Contains(scopes, "profile") {
		resp.Name = info.DisplayName
		resp.PreferredUsername = info.Username
		resp.Picture = info.AvatarURL
	}
	writeJSON(w, http.StatusOK, resp)
}

func (p *Provider) issueTokensForNewSession(ctx context.Context, app App, userID uuid.UUID, deviceID *uuid.UUID, scopes []string, nonce string, r *http.Request) (tokenResponse, error) {
	userInfo, err := p.store.GetUserClaimsInfo(ctx, userID)
	if err != nil {
		return tokenResponse{}, errors.New("user not found")
	}
	if userInfo.DisabledAt != nil {
		return tokenResponse{}, errors.New("user disabled")
	}

	refreshToken, err := auth.RandomToken(32)
	if err != nil {
		return tokenResponse{}, err
	}
	now := p.now().UTC()
	sessID := db.NewUUIDv7()
	sess := SessionRecord{
		ID:               sessID,
		UserID:           userID,
		DeviceID:         deviceID,
		AppID:            app.AppID,
		RefreshTokenHash: auth.HashToken(refreshToken),
		Scopes:           append([]string(nil), scopes...),
		IP:               clientIP(r),
		UserAgent:        r.UserAgent(),
		SlidingExpiresAt: now.Add(p.cfg.SessionSlidingWindow),
		CreatedAt:        now,
		LastRefreshedAt:  now,
	}
	if err := p.store.CreateSession(ctx, sess); err != nil {
		return tokenResponse{}, err
	}

	var deviceIDStr string
	if deviceID != nil {
		deviceIDStr = deviceID.String()
	}
	accessToken, idToken, err := p.mintJWTs(app, userInfo, sessID.String(), deviceIDStr, scopes, nonce)
	if err != nil {
		return tokenResponse{}, err
	}

	return tokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(p.cfg.AccessTokenTTL.Seconds()),
		RefreshToken: refreshToken,
		IDToken:      idToken,
		Scope:        strings.Join(scopes, " "),
	}, nil
}

func (p *Provider) mintJWTs(app App, user UserClaimsInfo, sessionID, deviceID string, scopes []string, nonce string) (accessToken, idToken string, err error) {
	claims := auth.Claims{
		Issuer:    p.cfg.IssuerURL,
		Subject:   user.UserID.String(),
		Email:     user.Email,
		Name:      user.DisplayName,
		DeviceID:  deviceID,
		SessionID: sessionID,
		Audience:  app.AppID,
		Azp:       app.AppID,
		AppTier:   app.Tier,
		Scope:     strings.Join(scopes, " "),
		Nonce:     nonce,
	}
	if app.Tier == TierEcosystem {
		claims.Fam = user.FamilyID
		claims.FamilyID = user.FamilyID
		claims.Teams = user.Teams
	}

	accessToken, err = p.jwt.SignTokenWithTTL(claims, p.cfg.AccessTokenTTL)
	if err != nil {
		return "", "", err
	}
	if slices.Contains(scopes, "openid") {
		idToken, err = p.jwt.SignTokenWithTTL(claims, p.cfg.AccessTokenTTL)
		if err != nil {
			return "", "", err
		}
	}
	return accessToken, idToken, nil
}

func (p *Provider) authenticateClient(ctx context.Context, clientID, clientSecret string) (App, error) {
	app, err := p.store.GetApp(ctx, clientID)
	if err != nil {
		return App{}, ErrInvalidClient
	}
	if app.ClientSecretHash != "" {
		ok, err := auth.VerifyPassword(clientSecret, app.ClientSecretHash)
		if err != nil || !ok {
			return App{}, ErrInvalidClient
		}
	}
	return app, nil
}

func validateAppScopes(app App, requested []string) error {
	if err := ValidateScopesForTier(app.Tier, requested); err != nil {
		return err
	}
	if len(app.AllowedScopes) > 0 {
		for _, s := range requested {
			if !slices.Contains(app.AllowedScopes, s) {
				return fmt.Errorf("%w: scope %q not allowed for app %s", ErrInvalidScope, s, app.AppID)
			}
		}
	}
	return nil
}

func extractClientCredentials(r *http.Request) (clientID, clientSecret string) {
	if id, secret, ok := r.BasicAuth(); ok {
		return id, secret
	}
	return strings.TrimSpace(r.FormValue("client_id")), r.FormValue("client_secret")
}

func extractBearerToken(header string) (string, bool) {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	return tok, tok != ""
}

func clientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	host := r.RemoteAddr
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		return strings.Trim(host[:idx], "[]")
	}
	return host
}

func generateUserCode() (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(9)
	for i, v := range raw {
		if i == 4 {
			b.WriteByte('-')
		}
		b.WriteByte(userCodeAlphabet[int(v)%len(userCodeAlphabet)])
	}
	return b.String(), nil
}

func normalizeUserCode(code string) string {
	c := strings.ToUpper(strings.TrimSpace(code))
	c = strings.ReplaceAll(c, " ", "")
	if len(c) == 8 && !strings.Contains(c, "-") {
		return c[:4] + "-" + c[4:]
	}
	return c
}

type oauthErrorBody struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

func writeOAuthError(w http.ResponseWriter, statusCode int, code, desc string) {
	writeJSON(w, statusCode, oauthErrorBody{
		Error:            code,
		ErrorDescription: desc,
	})
}

func writeJSON(w http.ResponseWriter, statusCode int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(v)
}

// MemoryStore is a thread-safe in-memory Store implementation for unit tests.
type MemoryStore struct {
	mu           sync.RWMutex
	apps         map[string]App
	users        map[uuid.UUID]UserClaimsInfo
	authCodes    map[string]AuthCodeRecord
	sessions     map[uuid.UUID]SessionRecord
	refreshIndex map[string]uuid.UUID
	deviceCodes  map[string]DeviceCodeRecord
	userCodeIdx  map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		apps:         make(map[string]App),
		users:        make(map[uuid.UUID]UserClaimsInfo),
		authCodes:    make(map[string]AuthCodeRecord),
		sessions:     make(map[uuid.UUID]SessionRecord),
		refreshIndex: make(map[string]uuid.UUID),
		deviceCodes:  make(map[string]DeviceCodeRecord),
		userCodeIdx:  make(map[string]string),
	}
}

func (s *MemoryStore) PutApp(app App) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps[app.AppID] = app
}

func (s *MemoryStore) PutUser(u UserClaimsInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[u.UserID] = u
}

func (s *MemoryStore) GetApp(_ context.Context, appID string) (App, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.apps[appID]
	if !ok {
		return App{}, ErrNotFound
	}
	return a, nil
}

func (s *MemoryStore) GetUserClaimsInfo(_ context.Context, userID uuid.UUID) (UserClaimsInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[userID]
	if !ok {
		return UserClaimsInfo{}, ErrNotFound
	}
	return u, nil
}

func (s *MemoryStore) CreateAuthCode(_ context.Context, rec AuthCodeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authCodes[rec.CodeHash] = rec
	return nil
}

func (s *MemoryStore) ConsumeAuthCode(_ context.Context, codeHash string, now time.Time) (AuthCodeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.authCodes[codeHash]
	if !ok || rec.ConsumedAt != nil || !now.Before(rec.ExpiresAt) {
		return AuthCodeRecord{}, ErrInvalidGrant
	}
	t := now
	rec.ConsumedAt = &t
	s.authCodes[codeHash] = rec
	return rec, nil
}

func (s *MemoryStore) CreateSession(_ context.Context, rec SessionRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[rec.ID] = rec
	s.refreshIndex[rec.RefreshTokenHash] = rec.ID
	return nil
}

func (s *MemoryStore) GetSessionByRefreshHash(_ context.Context, refreshHash string) (SessionRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.refreshIndex[refreshHash]
	if !ok {
		return SessionRecord{}, ErrNotFound
	}
	sess, ok := s.sessions[id]
	if !ok {
		return SessionRecord{}, ErrNotFound
	}
	return sess, nil
}

func (s *MemoryStore) RotateSessionRefreshToken(_ context.Context, sessionID uuid.UUID, oldHash, newHash string, newSlidingExp, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok || sess.RefreshTokenHash != oldHash || sess.RevokedAt != nil {
		return ErrInvalidGrant
	}
	delete(s.refreshIndex, oldHash)
	sess.RefreshTokenHash = newHash
	sess.SlidingExpiresAt = newSlidingExp
	sess.LastRefreshedAt = now
	s.sessions[sessionID] = sess
	s.refreshIndex[newHash] = sessionID
	return nil
}

func (s *MemoryStore) RevokeSessionByRefreshHash(_ context.Context, refreshHash string, now time.Time) (SessionRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.refreshIndex[refreshHash]
	if !ok {
		return SessionRecord{}, false, nil
	}
	sess := s.sessions[id]
	if sess.RevokedAt != nil {
		return sess, false, nil
	}
	t := now
	sess.RevokedAt = &t
	s.sessions[id] = sess
	return sess, true, nil
}

func (s *MemoryStore) CreateDeviceCode(_ context.Context, rec DeviceCodeRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceCodes[rec.DeviceCodeHash] = rec
	s.userCodeIdx[rec.UserCode] = rec.DeviceCodeHash
	return nil
}

func (s *MemoryStore) GetDeviceCodeByHash(_ context.Context, hash string) (DeviceCodeRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.deviceCodes[hash]
	if !ok {
		return DeviceCodeRecord{}, ErrNotFound
	}
	return rec, nil
}

func (s *MemoryStore) GetDeviceCodeByUserCode(_ context.Context, userCode string) (DeviceCodeRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hash, ok := s.userCodeIdx[userCode]
	if !ok {
		return DeviceCodeRecord{}, ErrNotFound
	}
	rec, ok := s.deviceCodes[hash]
	if !ok {
		return DeviceCodeRecord{}, ErrNotFound
	}
	return rec, nil
}

func (s *MemoryStore) UpdateDeviceCodePoll(_ context.Context, hash string, polledAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.deviceCodes[hash]
	if !ok {
		return ErrNotFound
	}
	t := polledAt
	rec.LastPolledAt = &t
	s.deviceCodes[hash] = rec
	return nil
}

func (s *MemoryStore) ApproveDeviceCode(_ context.Context, userCode string, userID uuid.UUID, deviceID *uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	hash, ok := s.userCodeIdx[userCode]
	if !ok {
		return ErrNotFound
	}
	rec := s.deviceCodes[hash]
	uid := userID
	rec.UserID = &uid
	rec.DeviceID = deviceID
	rec.Status = DeviceStatusApproved
	s.deviceCodes[hash] = rec
	return nil
}

func (s *MemoryStore) DenyDeviceCode(_ context.Context, userCode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	hash, ok := s.userCodeIdx[userCode]
	if !ok {
		return ErrNotFound
	}
	rec := s.deviceCodes[hash]
	rec.Status = DeviceStatusDenied
	s.deviceCodes[hash] = rec
	return nil
}

func (s *MemoryStore) ConsumeDeviceCode(_ context.Context, hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.deviceCodes[hash]
	if !ok || rec.Status != DeviceStatusApproved {
		return ErrInvalidGrant
	}
	rec.Status = DeviceStatusConsumed
	s.deviceCodes[hash] = rec
	return nil
}
