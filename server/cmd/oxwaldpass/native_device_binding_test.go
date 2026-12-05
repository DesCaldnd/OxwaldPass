package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/google/uuid"
)

func TestNativeDeviceBindingRefreshesOnlyProvenDevicePostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "native_device_bind_test_")
	const appID = "oxwald.buffer"
	user, otherUser, device, otherDevice, alternateDevice := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		id       uuid.UUID
		username string
	}{
		{user, "buffer-user"},
		{otherUser, "other-user"},
	} {
		if _, err := pool.Exec(ctx, "INSERT INTO users (id, username, email) VALUES ($1, $2, $3)",
			entry.id, entry.username, entry.username+"@example.invalid"); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range []struct{ id, owner uuid.UUID }{
		{device, user}, {otherDevice, otherUser}, {alternateDevice, user},
	} {
		if _, err := pool.Exec(ctx, `
INSERT INTO devices (id, user_id, name, platform, ed25519_pub, x25519_pub)
VALUES ($1, $2, 'Buffer fixture', 'ANDROID', $3, $4)`, entry.id, entry.owner, []byte(public), make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
	}
	const refresh = "synthetic-buffer-refresh"
	session := uuid.New()
	if _, err := pool.Exec(ctx, `
INSERT INTO apps (app_id, tier, allowed_scopes)
VALUES ($1, 'ECOSYSTEM', ARRAY['openid','devices:write'])`, appID); err != nil {
		t.Fatal(err)
	}
	store := oidc.NewPGStore(pool)
	if err := store.CreateSession(ctx, oidc.SessionRecord{
		ID: session, UserID: user, AppID: appID, RefreshTokenHash: auth.HashToken(refresh),
		Scopes: []string{"openid", "devices:write"}, SlidingExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(), LastRefreshedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	keys := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := keys.LoadOrInit(ctx); err != nil {
		t.Fatal(err)
	}
	const issuer = config.DefaultIssuerURL
	jwt := auth.NewJWTManager(keys, issuer, time.Minute)
	claims := auth.Claims{Subject: user.String(), SessionID: session.String(), Audience: appID, Azp: appID,
		AppTier: oidc.TierEcosystem, Scope: "openid devices:write"}
	access, err := jwt.SignAccessToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	adapter := &webAdapter{pool: pool, jwtMgr: jwt, nativeDeviceApps: map[string]nativeDeviceApp{appID: {}}}
	bind := func(target uuid.UUID, message []byte, expected int) {
		t.Helper()
		signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, message))
		data, err := json.Marshal(map[string]string{"device_id": target.String(), "signature": signature})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, nativeDeviceBindPath, strings.NewReader(string(data)))
		req.Header.Set("Authorization", "Bearer "+access)
		req.Header.Set("Content-Type", "application/json")
		reply := httptest.NewRecorder()
		adapter.serveNativeDeviceBinding(reply, req)
		if reply.Code != expected {
			t.Fatalf("bind returned %d, want %d", reply.Code, expected)
		}
	}
	bind(otherDevice, nativeDeviceBindingMessage(session, appID, otherDevice), http.StatusForbidden)
	bind(device, nativeDeviceBindingMessage(uuid.New(), appID, device), http.StatusForbidden)
	bind(device, nativeDeviceBindingMessage(session, appID, device), http.StatusNoContent)
	bind(device, nativeDeviceBindingMessage(session, appID, device), http.StatusNoContent)
	bind(alternateDevice, nativeDeviceBindingMessage(session, appID, alternateDevice), http.StatusForbidden)

	provider := oidc.NewProvider(oidc.Config{IssuerURL: issuer}, store, keys, jwt, nil)
	mux := http.NewServeMux()
	provider.RegisterRoutes(mux, "/pass")
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {appID}}
	req := httptest.NewRequest(http.MethodPost, "/pass/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reply := httptest.NewRecorder()
	mux.ServeHTTP(reply, req)
	var refreshed struct {
		AccessToken string `json:"access_token"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &refreshed) != nil || refreshed.AccessToken == "" {
		t.Fatalf("refresh failed, status %d: %s", reply.Code, reply.Body.String())
	}
	newClaims, err := jwt.VerifyAccessToken(ctx, refreshed.AccessToken)
	if err != nil || newClaims.DeviceID != device.String() || newClaims.SessionID != session.String() {
		t.Fatalf("refreshed token did not bind requested device: %v", err)
	}
}
