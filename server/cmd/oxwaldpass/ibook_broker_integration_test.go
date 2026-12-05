package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
)

func TestIBookAndroidBrokerUsesExistingPassSessionPostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "ibook_sso_test_")
	cfg, err := config.LoadFrom(func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureBuiltinPassApp(ctx, pool, cfg.IssuerURL); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO apps (app_id, tier, redirect_uris, allowed_scopes)
VALUES ($1, 'ECOSYSTEM', ARRAY[$2], ARRAY['openid','profile','email','devices:read','pulse:write'])`, ibookDeviceClientID, androidBrokerRedirect); err != nil {
		t.Fatal(err)
	}
	keys := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := keys.LoadOrInit(ctx); err != nil {
		t.Fatal(err)
	}
	jwt := auth.NewJWTManager(keys, cfg.IssuerURL, cfg.AccessTokenTTL())
	store := oidc.NewPGStore(pool)
	provider := oidc.NewProvider(oidc.Config{IssuerURL: cfg.IssuerURL}, store, keys, jwt, nil)
	adapter := newWebAdapter(pool, cfg, jwt, nil, store, provider, nil, nil, nil, nil)
	handler, err := web.NewHandler(web.Dependencies{Auth: adapter, Admin: adapter, Pulse: adapter, IssuerURL: cfg.IssuerURL})
	if err != nil {
		t.Fatal(err)
	}
	server := http.NewServeMux()
	provider.RegisterRoutes(server, "/pass")
	server.Handle("/", handler)
	uid := uuid.New()
	if _, err := pool.Exec(ctx, "INSERT INTO users (id, username, email) VALUES ($1, 'reader', 'reader@example.invalid')", uid); err != nil {
		t.Fatal(err)
	}
	user, _, err := adapter.loadWebUser(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	first, err := adapter.issueWebSessionTokens(ctx, uid, *user, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := adapter.issueWebSessionTokens(ctx, uid, *user, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}

	const consentPath = "/pass/api/v1/auth/native-consent"
	post := func(path, token string, body any) *httptest.ResponseRecorder {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(encoded))
		request.Header.Set("Content-Type", "application/json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, request)
		if rec.Header().Get("Set-Cookie") != "" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("native broker emitted a cookie or permitted caching")
		}
		return rec
	}
	verifier := strings.Repeat("q", 43)
	digest := sha256.Sum256([]byte(verifier))
	scopes := []string{"openid", "profile", "email"}
	input := web.NativeConsentRequest{ClientID: ibookDeviceClientID, RedirectURI: androidBrokerRedirect,
		Scopes: scopes, CodeChallenge: base64.RawURLEncoding.EncodeToString(digest[:]), CodeChallengeMethod: "S256"}
	if res := post(consentPath, "", input); res.Code != http.StatusUnauthorized {
		t.Fatalf("native broker accepted a request without a Pass session: %d", res.Code)
	}
	for _, rejected := range [][]string{{"openid", "profile"}, {"openid", "email", "email"}, {"openid", "profile", "email", "pulse:write"}, {"openid", "profile", "email", "devices:read"}} {
		bad := input
		bad.Scopes = rejected
		if res := post(consentPath, first.AccessToken, bad); res.Code != http.StatusBadRequest {
			t.Fatalf("native broker accepted incorrect IBook scope set: %d", res.Code)
		}
	}
	wrongRedirect := input
	wrongRedirect.RedirectURI = "oxwald-sso://desktop"
	if res := post(consentPath, first.AccessToken, wrongRedirect); res.Code != http.StatusForbidden {
		t.Fatalf("native broker accepted an unregistered redirect: %d", res.Code)
	}
	if _, err := pool.Exec(ctx, "UPDATE apps SET client_secret_hash = 'synthetic-confidential-client' WHERE app_id = $1", ibookDeviceClientID); err != nil {
		t.Fatal(err)
	}
	if res := post(consentPath, first.AccessToken, input); res.Code != http.StatusForbidden {
		t.Fatalf("native broker accepted a confidential IBook client: %d", res.Code)
	}
	if _, err := pool.Exec(ctx, "UPDATE apps SET client_secret_hash = '' WHERE app_id = $1", ibookDeviceClientID); err != nil {
		t.Fatal(err)
	}

	begin := func() string {
		t.Helper()
		res := post(consentPath, first.AccessToken, input)
		var c web.ConsentChallenge
		if res.Code != http.StatusCreated || json.Unmarshal(res.Body.Bytes(), &c) != nil || c.ChallengeID == "" || c.RedirectURI != androidBrokerRedirect {
			t.Fatalf("native broker rejected the valid authorization request: %d", res.Code)
		}
		return consentPath + "/" + c.ChallengeID
	}
	complete := func(path string) string {
		t.Helper()
		res := post(path, first.AccessToken, map[string]bool{"approved": true})
		var result map[string]string
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &result) != nil || len(result) != 1 || result["authorization_code"] == "" {
			t.Fatalf("native broker did not issue just one approved code: %d", res.Code)
		}
		return result["authorization_code"]
	}
	formExchange := func(code, redirect, verifier string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"grant_type": {oidc.GrantAuthorizationCode}, "client_id": {ibookDeviceClientID},
			"redirect_uri": {redirect}, "code": {code}, "code_verifier": {verifier}}
		request := httptest.NewRequest(http.MethodPost, "/pass/token", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, request)
		return rec
	}
	path := begin()
	if res := post(path, second.AccessToken, map[string]bool{"approved": true}); res.Code != http.StatusNotFound {
		t.Fatalf("a different Pass session completed consent: %d", res.Code)
	}
	declined := post(begin(), first.AccessToken, map[string]bool{"approved": false})
	var decline map[string]string
	if declined.Code != http.StatusOK || json.Unmarshal(declined.Body.Bytes(), &decline) != nil || decline["authorization_code"] != "" {
		t.Fatal("declining the UI consent issued a code")
	}
	code := complete(path)
	if res := post(path, first.AccessToken, map[string]bool{"approved": true}); res.Code != http.StatusNotFound {
		t.Fatalf("replayed Pass consent was accepted: %d", res.Code)
	}
	if res := formExchange(complete(begin()), androidBrokerRedirect, strings.Repeat("r", 43)); res.Code != http.StatusBadRequest {
		t.Fatalf("wrong PKCE verifier was accepted: %d", res.Code)
	}
	if res := formExchange(complete(begin()), wrongRedirect.RedirectURI, verifier); res.Code != http.StatusBadRequest {
		t.Fatalf("wrong authorization-code redirect was accepted: %d", res.Code)
	}
	response := formExchange(code, androidBrokerRedirect, verifier)
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &tokens) != nil || tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatalf("legitimate OxwaldIBook code exchange failed: %d", response.Code)
	}
	claims, err := jwt.VerifyAccessToken(ctx, tokens.AccessToken)
	if err != nil || claims.Subject != uid.String() || claims.Audience != ibookDeviceClientID || claims.Azp != ibookDeviceClientID ||
		!slices.Equal(strings.Fields(claims.Scope), scopes) {
		t.Fatal("OxwaldIBook received another account, audience or scope")
	}
	if tokens.AccessToken == first.AccessToken || post(consentPath, tokens.AccessToken, input).Code != http.StatusUnauthorized {
		t.Fatal("OxwaldIBook received or can act as a first-party Pass session")
	}
	if res := formExchange(code, androidBrokerRedirect, verifier); res.Code != http.StatusBadRequest {
		t.Fatalf("replayed authorization code was accepted: %d", res.Code)
	}
}
