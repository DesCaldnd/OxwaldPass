package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/devices"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"google.golang.org/grpc/metadata"
)

func TestIBookDeviceLoginPostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "ibook_device_test_")
	cfg, err := config.LoadFrom(func(key string) (string, bool) {
		if key == "WEBAUTHN_ANDROID_SHA256" {
			return strings.Repeat("12", 32), true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	store := oidc.NewPGStore(pool)
	keys := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := keys.LoadOrInit(ctx); err != nil {
		t.Fatal(err)
	}
	jwt := auth.NewJWTManager(keys, cfg.IssuerURL, cfg.AccessTokenTTL())
	provider := oidc.NewProvider(oidc.Config{IssuerURL: cfg.IssuerURL}, store, keys, jwt, nil)
	adapter := &webAdapter{pool: pool, cfg: cfg, oidcStore: store, oidcProvider: provider, jwtMgr: jwt}
	if err := adapter.configurePasskeys(); err != nil {
		t.Fatal(err)
	}
	h, err := web.NewHandler(web.Dependencies{Auth: adapter, Admin: adapter, Pulse: adapter, IssuerURL: cfg.IssuerURL})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	provider.RegisterRoutes(mux, "/pass")
	mux.Handle("/", h)

	if _, err := pool.Exec(ctx, `INSERT INTO apps (app_id, tier, allowed_scopes)
VALUES ($1, 'ECOSYSTEM', ARRAY['openid','profile','email','devices:read']),
       ('other.client', 'ECOSYSTEM', ARRAY['openid','profile','email'])`, ibookDeviceClientID); err != nil {
		t.Fatal(err)
	}
	const password = "device-login-fixture-password"
	uid := uuid.New()
	passwordHash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, username, email, password_hash)
VALUES ($1, 'reader', 'reader@example.invalid', $2)`, uid, passwordHash); err != nil {
		t.Fatal(err)
	}
	totpSetup, err := auth.GenerateTOTP("OxwaldPass", "reader")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO user_totp (user_id, secret_enc, enabled_at)
VALUES ($1, $2, NOW())`, uid, []byte(totpSetup.Secret)); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	coseKey, err := cbor.Marshal(map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(publicKey)})
	if err != nil {
		t.Fatal(err)
	}
	credentialID := []byte("ibook-fixture-credential")
	if err := auth.NewPGWebAuthnStore(pool).SaveCredential(ctx, auth.WebAuthnCredentialRecord{
		ID: uuid.New(), UserID: uid, CredentialID: credentialID, PublicKey: coseKey, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	formRequest := func(path string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	newGrant := func(client, scopes string) web.DeviceLoginGrant {
		t.Helper()
		res := formRequest("/pass/device/authorize", url.Values{"client_id": {client}, "scope": {scopes}})
		var result web.DeviceLoginGrant
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &result) != nil || result.DeviceCode == "" {
			t.Fatalf("device authorization failed: HTTP %d", res.Code)
		}
		result.ClientID = client
		return result
	}
	const base = "/pass/api/v1/auth/device/"
	requestCount := 0
	jsonRequest := func(path string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, base+path, bytes.NewReader(encoded))
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:12345", requestCount/15+1)
		requestCount++
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, req)
		if res.Header().Get("Set-Cookie") != "" || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("device endpoint created a browser session or allowed caching")
		}
		return res
	}
	expectError := func(res *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		var body struct{ Error string }
		if res.Code != status || json.Unmarshal(res.Body.Bytes(), &body) != nil || body.Error != code {
			t.Fatalf("expected HTTP %d %q, got HTTP %d %s", status, code, res.Code, res.Body.String())
		}
	}
	expectApproval := func(res *httptest.ResponseRecorder) {
		t.Helper()
		if res.Code != 200 || strings.TrimSpace(res.Body.String()) != `{"approved":true}` {
			t.Fatalf("expected approval, got HTTP %d %s", res.Code, res.Body.String())
		}
	}
	checkTokensAndPassport := func(grant web.DeviceLoginGrant) {
		t.Helper()
		form := url.Values{"grant_type": {oidc.GrantDeviceCode}, "client_id": {grant.ClientID}, "device_code": {grant.DeviceCode}}
		res := formRequest("/pass/token", form)
		var response struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &response) != nil || response.AccessToken == "" || response.RefreshToken == "" {
			t.Fatalf("token exchange failed: HTTP %d", res.Code)
		}
		claims, err := jwt.VerifyAccessToken(ctx, response.AccessToken)
		if err != nil || claims.Subject != uid.String() || claims.Audience != ibookDeviceClientID || claims.Azp != ibookDeviceClientID {
			t.Fatal("access token has the wrong audience or subject")
		}
		grpcCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+response.AccessToken))
		deviceCtx, err := authenticateGRPCContext(grpcCtx, idv1.DevicesService_RegisterDevice_FullMethodName, jwt, adapter.checkActiveCaller)
		if err != nil {
			t.Fatal(err)
		}
		device, err := devices.NewService(devices.NewPGStore(pool), nil).RegisterDevice(deviceCtx, &idv1.RegisterDeviceRequest{
			Name: "IBook fixture", Platform: idv1.DevicePlatform_DEVICE_PLATFORM_ANDROID, Ed25519Pub: publicKey,
		})
		if err != nil {
			t.Fatal(err)
		}
		passportCtx, err := authenticateGRPCContext(grpcCtx, idv1.AuthService_IssueOfflinePassport_FullMethodName, jwt, adapter.checkActiveCaller)
		if err != nil {
			t.Fatal(err)
		}
		passports := auth.NewPassportManager(keys, cfg.OfflinePassportDuration())
		passport, err := auth.NewGRPCService(nil, passports, adapter, nil).IssueOfflinePassport(passportCtx, &idv1.IssueOfflinePassportRequest{
			AppId: ibookDeviceClientID, DeviceId: device.GetDevice().GetDeviceId(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := passports.Verify(ctx, passport.GetPassport()); err != nil {
			t.Fatalf("OfflinePassport verification failed: %v", err)
		}
		expectError(formRequest("/pass/token", form), http.StatusBadRequest, "invalid_grant")
	}

	const scopes = "openid profile email"
	passwordGrant := newGrant(ibookDeviceClientID, scopes)
	passwordReq := web.DevicePasswordLogin{DeviceLoginGrant: passwordGrant, Identifier: "unlisted", Password: password}
	unknown := jsonRequest("password", passwordReq)
	expectError(unknown, 401, "invalid_credentials")
	passwordReq.Identifier, passwordReq.Password = "reader", "wrong-password"
	wrong := jsonRequest("password", passwordReq)
	expectError(wrong, 401, "invalid_credentials")
	if unknown.Body.String() != wrong.Body.String() {
		t.Fatal("credential error disclosed account existence")
	}
	passwordReq.Password = password
	expectError(jsonRequest("password", passwordReq), 401, "totp_required")
	passwordReq.TOTPCode, err = totp.GenerateCode(totpSetup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	expectApproval(jsonRequest("password", passwordReq))
	expectError(jsonRequest("password", passwordReq), 400, "invalid_grant")
	checkTokensAndPassport(passwordGrant)

	start := func(grant web.DeviceLoginGrant, identifier string) (string, string, []string) {
		t.Helper()
		res := jsonRequest("passkey/start", web.DevicePasskeyStart{DeviceLoginGrant: grant, Identifier: identifier})
		var response struct {
			SessionID string         `json:"session_id"`
			Options   map[string]any `json:"publicKey"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &response) != nil || response.SessionID == "" ||
			response.Options["rpId"] != "oxwald.ru" || response.Options["userVerification"] != "required" {
			t.Fatalf("invalid Credential Manager request options: HTTP %d", res.Code)
		}
		var ids []string
		descriptors, present := response.Options["allowCredentials"]
		if identifier == "" && present {
			t.Fatal("discoverable login unexpectedly restricted credential descriptors")
		}
		if identifier != "" {
			entries, ok := descriptors.([]any)
			if !ok || len(entries) != 8 {
				t.Fatal("named login did not return eight credential descriptors")
			}
			for _, entry := range entries {
				descriptor, ok := entry.(map[string]any)
				if !ok || descriptor["type"] != "public-key" || len(descriptor) != 2 {
					t.Fatal("named login exposed unexpected descriptor metadata")
				}
				ids = append(ids, descriptor["id"].(string))
			}
		}
		return response.SessionID, response.Options["challenge"].(string), ids
	}
	grant := newGrant(ibookDeviceClientID, scopes)
	sessionID, challenge, _ := start(grant, "")
	finishReq := web.DevicePasskeyFinish{DeviceLoginGrant: grant, SessionID: sessionID}
	finishReq.Credential = deviceLoginAssertion(t, privateKey, uid, credentialID, challenge, "oxwald.ru", adapter.ibookPasskeyOrigin, 0x05, 1)
	otherGrant := newGrant(ibookDeviceClientID, scopes)
	finishReq.DeviceLoginGrant = otherGrant
	expectError(jsonRequest("passkey/finish", finishReq), 400, "invalid_grant")
	finishReq.DeviceLoginGrant = grant
	expectApproval(jsonRequest("passkey/finish", finishReq))
	expectError(jsonRequest("passkey/finish", finishReq), 400, "invalid_grant")
	checkTokensAndPassport(grant)

	grant = newGrant(ibookDeviceClientID, scopes)
	sessionID, challenge, allowed := start(grant, "reader@example.invalid")
	knownID := base64.RawURLEncoding.EncodeToString(credentialID)
	if !slices.Contains(allowed, knownID) {
		t.Fatal("named owner assertion was not given the registered credential")
	}
	var storedAllowed int
	if err := pool.QueryRow(ctx, `SELECT jsonb_array_length(session_data->'allowed_credentials') FROM device_passkey_ceremonies WHERE device_code_hash = $1`, auth.HashToken(grant.DeviceCode)).Scan(&storedAllowed); err != nil || storedAllowed != 1 {
		t.Fatalf("named ceremony did not retain only the real credential: %d %v", storedAllowed, err)
	}
	named := web.DevicePasskeyFinish{DeviceLoginGrant: grant, SessionID: sessionID,
		Credential: deviceLoginAssertion(t, privateKey, uuid.Nil, credentialID, challenge, "oxwald.ru", adapter.ibookPasskeyOrigin, 0x05, 2)}
	unknownGrant := newGrant(ibookDeviceClientID, scopes)
	dummySession, dummyChallenge, dummy := start(unknownGrant, "unlisted@example.invalid")
	_, _, dummyAgain := start(newGrant(ibookDeviceClientID, scopes), "UNLISTED@example.invalid")
	if !slices.Equal(dummy, dummyAgain) || slices.Contains(dummy, knownID) {
		t.Fatal("nonexistent account response was distinguishable by unstable or registered IDs")
	}
	lengths := func(ids []string) []int {
		out := make([]int, 0, len(ids))
		for _, id := range ids {
			decoded, err := base64.RawURLEncoding.DecodeString(id)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, len(decoded))
		}
		slices.Sort(out)
		return out
	}
	if !slices.Equal(lengths(dummy), lengths(allowed)) || dummyChallenge == challenge {
		t.Fatal("named and decoy response shapes differ or challenges reused")
	}
	crossed := named
	crossed.DeviceLoginGrant = unknownGrant
	expectError(jsonRequest("passkey/finish", crossed), 400, "invalid_grant")
	mockID, err := base64.RawURLEncoding.DecodeString(dummy[0])
	if err != nil {
		t.Fatal(err)
	}
	expectError(jsonRequest("passkey/finish", web.DevicePasskeyFinish{DeviceLoginGrant: unknownGrant, SessionID: dummySession,
		Credential: deviceLoginAssertion(t, privateKey, uuid.Nil, mockID, dummyChallenge, "oxwald.ru", adapter.ibookPasskeyOrigin, 0x05, 2)}), 401, "invalid_credentials")
	expectApproval(jsonRequest("passkey/finish", named))
	expectError(jsonRequest("passkey/finish", named), 400, "invalid_grant")
	checkTokensAndPassport(grant)

	for _, scenario := range []struct {
		name, rp, origin, identifier string
		flags                        byte
	}{
		{"wrong_certificate", "oxwald.ru", "android:apk-key-hash:" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "", 0x05},
		{"web_origin", "oxwald.ru", "https://oxwald.ru", "", 0x05},
		{"wrong_rp", "example.invalid", adapter.ibookPasskeyOrigin, "", 0x05},
		{"without_uv", "oxwald.ru", adapter.ibookPasskeyOrigin, "reader", 0x01},
		{"wrong_identifier", "oxwald.ru", adapter.ibookPasskeyOrigin, "another-reader", 0x05},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			grant := newGrant(ibookDeviceClientID, scopes)
			sessionID, challenge, _ := start(grant, scenario.identifier)
			finish := web.DevicePasskeyFinish{DeviceLoginGrant: grant, SessionID: sessionID,
				Credential: deviceLoginAssertion(t, privateKey, uid, credentialID, challenge, scenario.rp, scenario.origin, scenario.flags, 3)}
			expectError(jsonRequest("passkey/finish", finish), 401, "invalid_credentials")
			expectError(jsonRequest("passkey/finish", finish), 400, "invalid_grant")
		})
	}
	for _, scenario := range []struct {
		name, identifier string
		handle           uuid.UUID
		credential       []byte
		wrongChallenge   bool
	}{
		{"discoverable_missing_handle", "", uuid.Nil, credentialID, false},
		{"named_wrong_handle", "reader", uuid.New(), credentialID, false},
		{"named_unknown_credential", "reader", uuid.Nil, []byte("not-an-owned-credential"), false},
		{"named_wrong_challenge", "reader", uuid.Nil, credentialID, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			grant := newGrant(ibookDeviceClientID, scopes)
			sessionID, testChallenge, _ := start(grant, scenario.identifier)
			if scenario.wrongChallenge {
				testChallenge = challenge
			}
			finish := web.DevicePasskeyFinish{DeviceLoginGrant: grant, SessionID: sessionID,
				Credential: deviceLoginAssertion(t, privateKey, scenario.handle, scenario.credential, testChallenge, "oxwald.ru", adapter.ibookPasskeyOrigin, 0x05, 3)}
			expectError(jsonRequest("passkey/finish", finish), 401, "invalid_credentials")
			expectError(jsonRequest("passkey/finish", finish), 400, "invalid_grant")
		})
	}
	grant = newGrant(ibookDeviceClientID, scopes)
	sessionID, challenge, _ = start(grant, "reader")
	if _, err := pool.Exec(ctx, `UPDATE device_passkey_ceremonies SET expires_at = NOW() - INTERVAL '1 second' WHERE device_code_hash = $1`, auth.HashToken(grant.DeviceCode)); err != nil {
		t.Fatal(err)
	}
	expectError(jsonRequest("passkey/finish", web.DevicePasskeyFinish{DeviceLoginGrant: grant, SessionID: sessionID,
		Credential: deviceLoginAssertion(t, privateKey, uid, credentialID, challenge, "oxwald.ru", adapter.ibookPasskeyOrigin, 0x05, 3)}), 400, "expired_token")
	wrongClient := newGrant("other.client", scopes)
	wrongClient.ClientID = ibookDeviceClientID
	expectError(jsonRequest("passkey/start", web.DevicePasskeyStart{DeviceLoginGrant: wrongClient}), 400, "invalid_grant")
	wrongScope := newGrant(ibookDeviceClientID, scopes+" devices:read")
	expectError(jsonRequest("passkey/start", web.DevicePasskeyStart{DeviceLoginGrant: wrongScope}), 400, "invalid_grant")
	expiredGrant := newGrant(ibookDeviceClientID, scopes)
	if _, err := pool.Exec(ctx, `UPDATE device_codes SET expires_at = NOW() - INTERVAL '1 second' WHERE device_code_hash = $1`, auth.HashToken(expiredGrant.DeviceCode)); err != nil {
		t.Fatal(err)
	}
	expectError(jsonRequest("passkey/start", web.DevicePasskeyStart{DeviceLoginGrant: expiredGrant}), 400, "expired_token")

	asset := httptest.NewRecorder()
	mux.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, "/.well-known/assetlinks.json", nil))
	var links []struct {
		Relations []string `json:"relation"`
		Target    struct {
			Namespace    string   `json:"namespace"`
			Package      string   `json:"package_name"`
			Fingerprints []string `json:"sha256_cert_fingerprints"`
			Site         string   `json:"site"`
		} `json:"target"`
	}
	if asset.Code != 200 || json.Unmarshal(asset.Body.Bytes(), &links) != nil || len(links) != 3 ||
		links[0].Target.Package != "ru.oxwald.pass" || len(links[0].Relations) != 2 ||
		links[1].Target.Package != "ru.oxwald.oxwaldibook" || len(links[1].Relations) != 1 ||
		!slices.Equal(links[1].Relations, []string{"delegate_permission/common.get_login_creds", "delegate_permission/common.handle_all_urls"}) || len(links[1].Target.Fingerprints) != 1 ||
		strings.ReplaceAll(strings.ToLower(links[1].Target.Fingerprints[0]), ":", "") != config.DefaultIBookAndroidSHA256 ||
		links[2].Target.Namespace != "web" || links[2].Target.Site != "https://oxwald.ru" ||
		!slices.Equal(links[2].Relations, []string{"delegate_permission/common.get_login_creds"}) {
		t.Fatalf("unexpected Android asset links: %s", asset.Body.String())
	}
}

func TestIBookDeviceLoginRateLimitsPostgres(t *testing.T) {
	ctx := t.Context()
	pool := openTestPostgres(t, "ibook_rate_test_")
	adapter := &webAdapter{pool: pool}
	const ip = "192.0.2.1"
	allow := func(grant, ip string) {
		t.Helper()
		if err := adapter.limitDeviceLogin(ctx, grant, ip); err != nil {
			t.Fatalf("expected rate bucket capacity: %v", err)
		}
	}
	block := func(grant, ip string) {
		t.Helper()
		if err := adapter.limitDeviceLogin(ctx, grant, ip); !errors.Is(err, web.ErrDeviceLoginRateLimited) {
			t.Fatalf("expected rate limit, got %v", err)
		}
	}
	for range 10 {
		allow("same-grant", ip)
	}
	block("same-grant", "192.0.2.2")
	for attempt := range 20 {
		allow(fmt.Sprintf("ip-grant-%d", attempt), ip)
	}
	block("extra-ip-grant", ip)
	for attempt := range 270 {
		allow(fmt.Sprintf("client-grant-%d", attempt), fmt.Sprintf("2001:db8::%x", attempt+1))
	}
	block("extra-client-grant", "192.0.2.3")
	if _, err := pool.Exec(ctx, `UPDATE device_login_rate_limits SET expires_at = NOW() - INTERVAL '1 second'`); err != nil {
		t.Fatal(err)
	}
	allow("same-grant", ip)
}

func deviceLoginAssertion(t *testing.T, privateKey ed25519.PrivateKey, userID uuid.UUID, credentialID []byte, challenge, rpID, origin string, flags byte, counter uint32) json.RawMessage {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	clientData, err := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": challenge, "origin": origin})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(rpID))
	authData := binary.BigEndian.AppendUint32(append(rpHash[:], flags), counter)
	clientHash := sha256.Sum256(clientData)
	signature := ed25519.Sign(privateKey, append(bytes.Clone(authData), clientHash[:]...))
	response := map[string]string{
		"clientDataJSON": encode(clientData), "authenticatorData": encode(authData), "signature": encode(signature),
	}
	if userID != uuid.Nil {
		response["userHandle"] = encode(userID[:])
	}
	assertion, err := json.Marshal(map[string]any{
		"id": encode(credentialID), "rawId": encode(credentialID), "type": "public-key",
		"response": response,
	})
	if err != nil {
		t.Fatal(err)
	}
	return assertion
}
