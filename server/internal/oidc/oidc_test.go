package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/google/uuid"
)

func setupTestProvider(t *testing.T) (*Provider, *MemoryStore, *auth.KeyManager, *auth.JWTManager, *auth.RevocationHub, uuid.UUID) {
	t.Helper()
	ctx := context.Background()

	km := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := km.LoadOrInit(ctx); err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	jwtMgr := auth.NewJWTManager(km, "https://oxwald.ru/pass", 15*time.Minute)
	hub := auth.NewRevocationHub(16)
	store := NewMemoryStore()

	userID := uuid.New()
	now := time.Now().UTC()
	store.PutUser(UserClaimsInfo{
		UserID:          userID,
		Username:        "alice",
		DisplayName:     "Alice Oxwald",
		Email:           "alice@oxwald.ru",
		EmailVerifiedAt: &now,
		AvatarURL:       "https://oxwald.ru/avatars/alice.png",
		FamilyID:        "fam-1",
		Teams:           map[string]string{"team-1": "OWNER"},
	})
	store.PutApp(App{
		AppID:        "oxwald-notes",
		Tier:         TierEcosystem,
		RedirectURIs: []string{"oxwald://callback"},
	})
	store.PutApp(App{
		AppID:        "third-party-blog",
		Tier:         TierExternal,
		RedirectURIs: []string{"https://blog.example.com/cb"},
	})

	p := NewProvider(Config{
		IssuerURL:            "https://oxwald.ru/pass",
		AccessTokenTTL:       15 * time.Minute,
		SessionSlidingWindow: 180 * 24 * time.Hour,
	}, store, km, jwtMgr, hub)

	return p, store, km, jwtMgr, hub, userID
}

func makePKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestValidateScopesForTier(t *testing.T) {
	if err := ValidateScopesForTier(TierExternal, []string{"openid", "profile", "email"}); err != nil {
		t.Fatalf("expected EXTERNAL to allow openid profile email, got %v", err)
	}

	forbiddenForExternal := []string{
		"pulse:write",
		"pulse:read",
		"devices:read",
		"devices:write",
		"vault:read",
		"vault:write",
		"groups:read",
		"groups:write",
		"notify:send",
		"actions:invoke",
		"offline_access",
		"admin:all",
	}
	for _, scope := range forbiddenForExternal {
		if err := ValidateScopesForTier(TierExternal, []string{"openid", scope}); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("expected EXTERNAL scope %q to fail with ErrInvalidScope, got %v", scope, err)
		}
	}

	if err := ValidateScopesForTier(TierEcosystem, []string{
		"openid", "profile", "email", "pulse:write", "devices:read", "vault:write", "groups:read", "notify:send", "actions:invoke",
	}); err != nil {
		t.Fatalf("expected ECOSYSTEM scopes to pass, got %v", err)
	}
}

func TestVerifyPKCE(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk1234567890"
	challenge := makePKCEChallenge(verifier)

	if err := VerifyPKCE(verifier, challenge, "S256"); err != nil {
		t.Fatalf("expected valid PKCE S256 to pass, got %v", err)
	}
	if err := VerifyPKCE(verifier, challenge, "plain"); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("expected plain method to fail, got %v", err)
	}
	if err := VerifyPKCE("wrong-verifier-with-enough-length-0123456789abcdef", challenge, "S256"); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("expected mismatched verifier to fail, got %v", err)
	}
	if err := VerifyPKCE("too-short", challenge, "S256"); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("expected short verifier to fail, got %v", err)
	}
}

func TestDiscoveryAndJWKS(t *testing.T) {
	p, _, _, _, _, _ := setupTestProvider(t)
	h := p.Handler("/pass")

	req := httptest.NewRequest(http.MethodGet, "/pass/.well-known/openid-configuration", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("discovery status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(ReleaseRevisionHeader) != "" {
		t.Fatal("discovery exposes a revision without release build metadata")
	}

	var doc discoveryDocument
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal discovery: %v", err)
	}
	if doc.Issuer != "https://oxwald.ru/pass" ||
		doc.JWKSURI != "https://oxwald.ru/pass/.well-known/jwks.json" ||
		doc.DeviceAuthorizationEndpoint != "https://oxwald.ru/pass/device/authorize" ||
		len(doc.CodeChallengeMethodsSupported) != 1 || doc.CodeChallengeMethodsSupported[0] != "S256" {
		t.Fatalf("unexpected discovery doc: %+v", doc)
	}

	p.cfg.ReleaseRevision = "0123456789abcdef0123456789abcdef01234567"
	releaseDiscovery := httptest.NewRecorder()
	h.ServeHTTP(releaseDiscovery, req)
	if releaseDiscovery.Code != http.StatusOK || releaseDiscovery.Header().Get(ReleaseRevisionHeader) != p.cfg.ReleaseRevision {
		t.Fatal("discovery did not serve its build revision")
	}

	req2 := httptest.NewRequest(http.MethodGet, "/pass/.well-known/jwks.json", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("jwks status=%d", rec2.Code)
	}
	if rec2.Header().Get(ReleaseRevisionHeader) != "" {
		t.Fatal("JWKS should not expose a build revision")
	}
	var jwks auth.JWKSDocument
	if err := json.Unmarshal(rec2.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) != 1 {
		t.Fatalf("unexpected jwks: %s err=%v", rec2.Body.String(), err)
	}
}

func TestAuthCodePKCEAndRefreshRotationAndRevokeAndUserInfo(t *testing.T) {
	ctx := context.Background()
	p, _, _, jwtMgr, hub, userID := setupTestProvider(t)
	h := p.Handler("/pass")

	verifier := "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	challenge := makePKCEChallenge(verifier)

	// External app requesting ecosystem scope must be rejected at issuance
	if _, err := p.IssueAuthorizationCode(ctx, AuthorizeInput{
		ClientID:            "third-party-blog",
		UserID:              userID,
		RedirectURI:         "https://blog.example.com/cb",
		Scopes:              []string{"openid", "pulse:write"},
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
	}); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope for EXTERNAL app, got %v", err)
	}

	// Issue valid auth code for ECOSYSTEM app
	code, err := p.IssueAuthorizationCode(ctx, AuthorizeInput{
		ClientID:            "oxwald-notes",
		UserID:              userID,
		RedirectURI:         "oxwald://callback",
		Scopes:              []string{"openid", "profile", "email", "pulse:write"},
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		Nonce:               "nonce-1",
	})
	if err != nil {
		t.Fatalf("IssueAuthorizationCode: %v", err)
	}

	// Exchange code for tokens
	form := url.Values{
		"grant_type":    {GrantAuthorizationCode},
		"code":          {code},
		"client_id":     {"oxwald-notes"},
		"redirect_uri":  {"oxwald://callback"},
		"code_verifier": {verifier},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/pass/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token exchange status=%d body=%s", rec.Code, rec.Body.String())
	}

	var tokResp tokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("unmarshal tokenResponse: %v", err)
	}
	if tokResp.AccessToken == "" || tokResp.RefreshToken == "" || tokResp.IDToken == "" {
		t.Fatalf("expected access, refresh, id tokens: %+v", tokResp)
	}

	claims, err := jwtMgr.VerifyAccessToken(ctx, tokResp.AccessToken)
	if err != nil {
		t.Fatalf("VerifyAccessToken: %v", err)
	}
	if claims.Subject != userID.String() || claims.AppTier != TierEcosystem || claims.Fam != "fam-1" {
		t.Fatalf("unexpected access token claims: %+v", claims)
	}

	// Reusing the same authorization code must fail
	recReplay := httptest.NewRecorder()
	reqReplay := httptest.NewRequest(http.MethodPost, "/pass/token", strings.NewReader(form.Encode()))
	reqReplay.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on auth code replay, got %d", recReplay.Code)
	}

	// UserInfo endpoint
	uiRec := httptest.NewRecorder()
	uiReq := httptest.NewRequest(http.MethodGet, "/pass/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	h.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK {
		t.Fatalf("userinfo status=%d body=%s", uiRec.Code, uiRec.Body.String())
	}
	var ui userInfoResponse
	_ = json.Unmarshal(uiRec.Body.Bytes(), &ui)
	if ui.Sub != userID.String() || ui.Email != "alice@oxwald.ru" || !ui.EmailVerified || ui.PreferredUsername != "alice" {
		t.Fatalf("unexpected userinfo: %+v", ui)
	}

	// Refresh Token Rotation
	refForm := url.Values{
		"grant_type":    {GrantRefreshToken},
		"refresh_token": {tokResp.RefreshToken},
		"client_id":     {"oxwald-notes"},
	}
	refRec := httptest.NewRecorder()
	refReq := httptest.NewRequest(http.MethodPost, "/pass/token", strings.NewReader(refForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(refRec, refReq)
	if refRec.Code != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", refRec.Code, refRec.Body.String())
	}
	var rotated tokenResponse
	_ = json.Unmarshal(refRec.Body.Bytes(), &rotated)
	if rotated.RefreshToken == "" || rotated.RefreshToken == tokResp.RefreshToken {
		t.Fatal("expected rotated refresh token to differ from old token")
	}

	// Old refresh token must no longer work
	oldRefRec := httptest.NewRecorder()
	oldRefReq := httptest.NewRequest(http.MethodPost, "/pass/token", strings.NewReader(refForm.Encode()))
	oldRefReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(oldRefRec, oldRefReq)
	if oldRefRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for old refresh token, got %d", oldRefRec.Code)
	}

	// Revoke rotated refresh token and verify revocation event is published
	revCh, unsub := hub.Subscribe(ctx, nil)
	defer unsub()

	revForm := url.Values{"token": {rotated.RefreshToken}}
	revRec := httptest.NewRecorder()
	revReq := httptest.NewRequest(http.MethodPost, "/pass/revoke", strings.NewReader(revForm.Encode()))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke status=%d", revRec.Code)
	}
	select {
	case ev := <-revCh:
		if ev.GetUserId() != userID.String() {
			t.Fatalf("unexpected revocation event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("expected RevocationEvent after /revoke")
	}

	// Using revoked refresh token must fail
	afterRevForm := url.Values{
		"grant_type":    {GrantRefreshToken},
		"refresh_token": {rotated.RefreshToken},
		"client_id":     {"oxwald-notes"},
	}
	afterRevRec := httptest.NewRecorder()
	afterRevReq := httptest.NewRequest(http.MethodPost, "/pass/token", strings.NewReader(afterRevForm.Encode()))
	afterRevReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(afterRevRec, afterRevReq)
	if afterRevRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 after revoke, got %d", afterRevRec.Code)
	}
}

func TestDeviceAuthorizationGrant(t *testing.T) {
	ctx := context.Background()
	p, _, _, _, _, userID := setupTestProvider(t)
	h := p.Handler("/pass")

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	p.SetClock(func() time.Time { return now })

	// External app requesting vault:read must fail with invalid_scope
	badForm := url.Values{"client_id": {"third-party-blog"}, "scope": {"openid vault:read"}}
	badRec := httptest.NewRecorder()
	badReq := httptest.NewRequest(http.MethodPost, "/pass/device/authorize", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest || !strings.Contains(badRec.Body.String(), "invalid_scope") {
		t.Fatalf("expected invalid_scope, got %d %s", badRec.Code, badRec.Body.String())
	}

	// Start device authorization
	devForm := url.Values{"client_id": {"oxwald-notes"}, "scope": {"openid email"}}
	devRec := httptest.NewRecorder()
	devReq := httptest.NewRequest(http.MethodPost, "/pass/device/authorize", strings.NewReader(devForm.Encode()))
	devReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(devRec, devReq)
	if devRec.Code != http.StatusOK {
		t.Fatalf("device authorize status=%d body=%s", devRec.Code, devRec.Body.String())
	}
	var devResp deviceAuthorizeResponse
	_ = json.Unmarshal(devRec.Body.Bytes(), &devResp)
	if devResp.DeviceCode == "" || devResp.UserCode == "" {
		t.Fatalf("unexpected device response: %+v", devResp)
	}

	poll := func() *httptest.ResponseRecorder {
		pf := url.Values{
			"grant_type":  {GrantDeviceCode},
			"client_id":   {"oxwald-notes"},
			"device_code": {devResp.DeviceCode},
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/pass/token", strings.NewReader(pf.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1st poll -> authorization_pending
	r1 := poll()
	if r1.Code != http.StatusBadRequest || !strings.Contains(r1.Body.String(), "authorization_pending") {
		t.Fatalf("expected authorization_pending, got %d %s", r1.Code, r1.Body.String())
	}

	// Immediate 2nd poll -> slow_down
	r2 := poll()
	if r2.Code != http.StatusBadRequest || !strings.Contains(r2.Body.String(), "slow_down") {
		t.Fatalf("expected slow_down, got %d %s", r2.Code, r2.Body.String())
	}

	// Approve device code and advance clock
	now = now.Add(6 * time.Second)
	if err := p.ApproveDeviceCode(ctx, devResp.UserCode, userID, nil); err != nil {
		t.Fatalf("ApproveDeviceCode: %v", err)
	}

	// Poll -> 200 OK with tokens
	r3 := poll()
	if r3.Code != http.StatusOK {
		t.Fatalf("expected 200 after approval, got %d %s", r3.Code, r3.Body.String())
	}
	var tok tokenResponse
	_ = json.Unmarshal(r3.Body.Bytes(), &tok)
	if tok.AccessToken == "" || tok.RefreshToken == "" {
		t.Fatalf("expected tokens, got %+v", tok)
	}
}
