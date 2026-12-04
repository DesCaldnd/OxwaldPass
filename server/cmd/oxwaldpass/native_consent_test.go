package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"github.com/DesCaldnd/OxwaldPass/server/internal/auth"
	"github.com/DesCaldnd/OxwaldPass/server/internal/config"
	"github.com/DesCaldnd/OxwaldPass/server/internal/oidc"
	"github.com/DesCaldnd/OxwaldPass/server/internal/web"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestNativeConsentIssuesOnePKCEBoundCodeForMatchingSession(t *testing.T) {
	ctx := context.Background()
	const issuer = "https://oxwald.ru/pass"
	store := oidc.NewMemoryStore()
	app := oidc.App{
		AppID:         "oxwald-test",
		Tier:          oidc.TierEcosystem,
		AllowedScopes: []string{"openid"},
		RedirectURIs:  []string{"oxwald-sso://desktop"},
	}
	store.PutApp(app)
	store.PutApp(oidc.App{
		AppID:        "external",
		Tier:         oidc.TierExternal,
		RedirectURIs: []string{app.RedirectURIs[0], "https://example.test/return"},
	})
	uid := uuid.New()
	store.PutUser(oidc.UserClaimsInfo{UserID: uid})
	keys := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := keys.LoadOrInit(ctx); err != nil {
		t.Fatal(err)
	}
	jwtManager := auth.NewJWTManager(keys, issuer, 15*time.Minute)
	provider := oidc.NewProvider(oidc.Config{IssuerURL: issuer}, store, keys, jwtManager, nil)
	adapter := newWebAdapter(nil, config.Config{}, jwtManager, nil, store, provider, nil, nil, nil, nil)
	session := uuid.NewString()
	verifier := strings.Repeat("S", 43)
	digest := sha256.Sum256([]byte(verifier))
	input := web.NativeConsentRequest{
		ClientID:            app.AppID,
		RedirectURI:         app.RedirectURIs[0],
		CodeChallenge:       base64.RawURLEncoding.EncodeToString(digest[:]),
		CodeChallengeMethod: "S256",
		Scopes:              []string{"openid"},
	}
	invalid := input
	invalid.Scopes = []string{"vault:write"}
	if _, err := adapter.BeginNativeConsent(ctx, uid.String(), session, invalid); !errors.Is(err, web.ErrInvalidInput) {
		t.Fatalf("unexpected disallowed scope result: %v", err)
	}
	invalid = input
	invalid.ClientID = "external"
	if _, err := adapter.BeginNativeConsent(ctx, uid.String(), session, invalid); !errors.Is(err, web.ErrForbidden) {
		t.Fatalf("unexpected external client result: %v", err)
	}
	external := invalid
	external.RedirectURI = "https://example.test/return"
	extChallenge, err := adapter.BeginNativeConsent(ctx, uid.String(), session, external)
	if err != nil || extChallenge.AppTier != web.TierExternal {
		t.Fatalf("registered external callback refused or mislabeled: %+v %v", extChallenge, err)
	}
	external.Scopes = []string{"vault:write"}
	if _, err := adapter.BeginNativeConsent(ctx, uid.String(), session, external); !errors.Is(err, web.ErrInvalidInput) {
		t.Fatalf("external app got a first-party scope: %v", err)
	}
	if code, err := adapter.CompleteNativeConsent(ctx, uid.String(), session, extChallenge.ChallengeID, false); code != "" || err != nil {
		t.Fatalf("denied consent issued a code or failed: %q %v", code, err)
	}
	challenge, err := adapter.BeginNativeConsent(ctx, uid.String(), session, input)
	if err != nil {
		t.Fatal(err)
	}
	id := challenge.ChallengeID
	if _, err := adapter.GetConsentChallenge(ctx, id); !errors.Is(err, web.ErrNotFound) {
		t.Fatalf("native challenge exposed via web consent: %v", err)
	}
	if _, err := adapter.SubmitConsent(ctx, web.ConsentDecision{ChallengeID: id}); !errors.Is(err, web.ErrNotFound) {
		t.Fatalf("web consumed native challenge: %v", err)
	}
	if _, err := adapter.CompleteNativeConsent(ctx, uid.String(), uuid.NewString(), id, true); !errors.Is(err, web.ErrNotFound) {
		t.Fatalf("different session completed consent: %v", err)
	}
	code, err := adapter.CompleteNativeConsent(ctx, uid.String(), session, id, true)
	if err != nil || code == "" {
		t.Fatalf("matching session completion failed: %v", err)
	}
	if _, err := adapter.CompleteNativeConsent(ctx, uid.String(), session, id, true); !errors.Is(err, web.ErrNotFound) {
		t.Fatalf("native challenge replay was accepted: %v", err)
	}
	values := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {app.AppID},
		"redirect_uri":  {input.RedirectURI},
		"code_verifier": {verifier},
	}
	request := httptest.NewRequest(http.MethodPost, "/pass/token", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	provider.Handler("/pass").ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "access_token") {
		t.Fatalf("PKCE exchange failed: %d %s", response.Code, response.Body)
	}
}

func TestAppAccessTokenCannotActAsHubSession(t *testing.T) {
	ctx := context.Background()
	keys := auth.NewKeyManager(auth.NewMemorySigningKeyStore())
	if err := keys.LoadOrInit(ctx); err != nil {
		t.Fatal(err)
	}
	jwtManager := auth.NewJWTManager(keys, "https://oxwald.ru/pass", 15*time.Minute)
	adapter := &webAdapter{jwtMgr: jwtManager}
	for _, tt := range []struct {
		audience string
		tier     string
		azp      string
	}{
		{audience: "external", tier: oidc.TierExternal},
		{audience: builtinPassAppID, tier: oidc.TierExternal},
		{audience: "ecosystem", tier: oidc.TierEcosystem},
		{audience: builtinPassAppID, tier: oidc.TierEcosystem, azp: "other-app"},
	} {
		token, err := jwtManager.SignAccessToken(auth.Claims{
			Subject:   uuid.NewString(),
			SessionID: uuid.NewString(),
			Audience:  tt.audience,
			Azp:       tt.azp,
			AppTier:   tt.tier,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := adapter.AuthenticateToken(ctx, token); !errors.Is(err, web.ErrUnauthorized) {
			t.Fatalf("accepted non-hub token: %+v", tt)
		}
		if tt.tier == oidc.TierExternal {
			withToken := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+token))
			if _, err := authenticateGRPCContext(withToken, idv1.GroupsService_GetMyGroups_FullMethodName, jwtManager, nil); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("external token unexpectedly got gRPC access: %v", err)
			}
		}
	}
}
